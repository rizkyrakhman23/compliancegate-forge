/**
 * ComplianceGate backend (Forge functions).
 *
 * v3 changes:
 *  - Every Jira/Confluence call runs as the signed-in user (`asUser()`), so ComplianceGate can
 *    only read and write what that user is allowed to. If a source is not readable the engine
 *    reports UNKNOWN instead of guessing.
 *  - Evidence comes from Jira's own records: comment authors and timestamps, the changelog
 *    (status transitions, edits), assignee/reporter and fix versions.
 *  - The Radar can audit a whole fix version with pagination, and reports coverage.
 *  - Forge KVS (`kvs`, app storage) is still used for custom rules and score history.
 */

import Resolver from '@forge/resolver';
import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import {
  FRAMEWORKS,
  assertValidIssueKey,
  assertValidProjectKey,
  extractPlainTextFromAdf,
  evaluateCompliance,
  evaluateProjectRelease,
  buildConfluenceAuditHtml,
  buildProjectReleaseDossierHtml,
  buildRemediationCommentAdf,
  buildAuditSample,
  buildSamplePackHtml
} from './compliance/engine.js';

const resolver = new Resolver();
const CUSTOM_CONTROLS_KEY = 'policy:custom-controls';
const ISSUE_FIELDS = 'summary,description,labels,comment,assignee,reporter,status,fixVersions';
const RELEASE_SCAN_LIMIT = 200; // issues per release scan; coverage reports anything beyond this
const RECENT_SCAN_LIMIT = 50; // issues when no fix version is chosen

// Simple call counter so we can report honest API usage per audit. `mode` picks the identity:
// 'user' (default) for everything a person triggers, 'app' only for the workflow validator,
// which Jira runs without a user context and which reads nothing but the issue in transition.
function newMeter(mode = 'user') {
  return { calls: 0, mode };
}

async function jira(meter, path, options) {
  meter.calls += 1;
  const client = meter.mode === 'app' ? api.asApp() : api.asUser();
  return client.requestJira(path, options);
}

async function confluence(meter, path, options) {
  meter.calls += 1;
  return api.asUser().requestConfluence(path, options);
}

// ---------------------------------------------------------------------------------------
// Storage helpers (Forge KVS, app-level storage)
// ---------------------------------------------------------------------------------------

async function loadCustomControls() {
  try {
    const saved = await kvs.get(CUSTOM_CONTROLS_KEY);
    return Array.isArray(saved) ? saved : [];
  } catch (err) {
    console.warn('KVS loadCustomControls fallback:', err.message);
    return [];
  }
}

async function recordAuditHistory(issueKey, auditResult) {
  const historyKey = `audit:history:${issueKey}:${auditResult.framework}`;
  let previousScore = null;
  let previousVerdict = null;
  try {
    const prev = await kvs.get(historyKey);
    if (prev && typeof prev.score === 'number') {
      previousScore = prev.score;
      previousVerdict = prev.verdict || null;
    }
    await kvs.set(historyKey, {
      score: auditResult.score,
      verdict: auditResult.verdict,
      fingerprint: auditResult.evidenceFingerprint,
      evaluatedAt: auditResult.evaluatedAt
    });
  } catch (err) {
    console.warn('KVS history update skipped:', err.message);
  }
  return {
    previousScore,
    previousVerdict,
    scoreDelta: previousScore === null ? null : auditResult.score - previousScore
  };
}

// ---------------------------------------------------------------------------------------
// Jira readers
// ---------------------------------------------------------------------------------------

/** Maps status id -> status category key ('new' | 'indeterminate' | 'done'). */
async function loadStatusCategories(meter) {
  try {
    const res = await jira(meter, route`/rest/api/3/status`);
    if (!res.ok) return null;
    const list = await res.json();
    const map = {};
    for (const s of list || []) map[String(s.id)] = s.statusCategory?.key || null;
    return map;
  } catch (err) {
    console.warn('Status categories unavailable:', err.message);
    return null;
  }
}

function mapComment(c) {
  return {
    id: String(c.id),
    authorId: c.author?.accountId || null,
    authorName: c.author?.displayName || 'Unknown user',
    authorType: c.author?.accountType || 'unknown',
    created: c.created,
    text: extractPlainTextFromAdf(c.body)
  };
}

function mapHistory(h) {
  return {
    authorId: h.author?.accountId || null,
    authorName: h.author?.displayName || 'Unknown user',
    authorType: h.author?.accountType || 'unknown',
    created: h.created,
    items: (h.items || []).map((i) => ({
      field: i.field,
      fieldId: i.fieldId,
      from: i.from,
      to: i.to,
      fromString: i.fromString,
      toString: i.toString
    }))
  };
}

/** Reads the full changelog when the embedded one is incomplete (capped at 500 entries). */
async function loadFullChangelog(meter, issueKey) {
  const all = [];
  let startAt = 0;
  for (let page = 0; page < 5; page += 1) {
    const res = await jira(meter, route`/rest/api/3/issue/${issueKey}/changelog?startAt=${startAt}&maxResults=100`);
    if (!res.ok) return null;
    const data = await res.json();
    all.push(...(data.values || []));
    if (data.isLast !== false || !(data.values || []).length) break;
    startAt += data.values.length;
  }
  return all;
}

/** Reads all comments when the embedded list is incomplete (capped at 500). */
async function loadAllComments(meter, issueKey) {
  const all = [];
  let startAt = 0;
  for (let page = 0; page < 5; page += 1) {
    const res = await jira(meter, route`/rest/api/3/issue/${issueKey}/comment?startAt=${startAt}&maxResults=100`);
    if (!res.ok) return null;
    const data = await res.json();
    all.push(...(data.comments || []));
    if (startAt + (data.comments || []).length >= (data.total || 0) || !(data.comments || []).length) break;
    startAt += data.comments.length;
  }
  return all;
}

/** Turns a raw Jira issue (with expand=changelog) into the engine's input. */
async function toEngineInput(meter, issue) {
  const fields = issue.fields || {};
  const key = issue.key;

  // Comments
  let rawComments = fields.comment?.comments || [];
  let commentsReadable = Boolean(fields.comment);
  if (fields.comment && (fields.comment.total || 0) > rawComments.length) {
    const full = await loadAllComments(meter, key);
    if (full) rawComments = full;
    else commentsReadable = false;
  }

  // Changelog
  let histories = issue.changelog?.histories;
  let changelogReadable = Array.isArray(histories);
  if (changelogReadable && (issue.changelog.total || 0) > histories.length) {
    const full = await loadFullChangelog(meter, key);
    if (full) histories = full;
    else changelogReadable = false;
  }
  if (!changelogReadable) {
    const full = await loadFullChangelog(meter, key);
    if (full) {
      histories = full;
      changelogReadable = true;
    }
  }

  return {
    issueKey: key,
    summary: fields.summary || '',
    descriptionText: extractPlainTextFromAdf(fields.description),
    comments: rawComments.map(mapComment),
    labels: fields.labels || [],
    assigneeId: fields.assignee?.accountId || null,
    assigneeName: fields.assignee?.displayName || null,
    reporterId: fields.reporter?.accountId || null,
    statusName: fields.status?.name || '',
    statusCategory: fields.status?.statusCategory?.key || '',
    changelog: changelogReadable ? (histories || []).map(mapHistory) : undefined,
    fixVersions: (fields.fixVersions || []).map((v) => ({ id: v.id, name: v.name, released: Boolean(v.released), releaseDate: v.releaseDate || null })),
    readable: { changelog: changelogReadable, comments: commentsReadable }
  };
}

async function fetchIssue(meter, rawIssueKey) {
  const issueKey = assertValidIssueKey(rawIssueKey);
  const res = await jira(meter, route`/rest/api/3/issue/${issueKey}?fields=${ISSUE_FIELDS}&expand=changelog`);
  if (!res.ok) {
    throw new Error(
      res.status === 404 || res.status === 403
        ? `You do not have permission to view ${issueKey}, or it does not exist.`
        : `Failed to read Jira issue ${issueKey}: HTTP ${res.status}`
    );
  }
  return res.json();
}

// ---------------------------------------------------------------------------------------
// Confluence readers (as the user, so restricted pages stay hidden)
// ---------------------------------------------------------------------------------------

/**
 * Reads recent Confluence pages the user can see. Returns { pages, readable }.
 * Each page keeps its version number so reports can say which revision was checked.
 */
async function loadConfluencePages(meter) {
  const sopRegex = /\b(sop|soc\s?2|hipaa|iso|pci|compliance|policy|governance|security|change record|design)\b/i;
  try {
    const res = await confluence(meter, route`/wiki/api/v2/pages?limit=25&status=current&sort=-modified-date&body-format=storage`);
    if (!res.ok) {
      console.warn(`Confluence pages returned HTTP ${res.status}`);
      return { pages: [], readable: false };
    }
    const data = await res.json();
    const pages = [];
    for (const page of data.results || []) {
      const title = page.title || '';
      if (/^ComplianceGate (Audit|Release)/.test(title)) continue; // our own reports are never evidence
      const text = (page.body?.storage?.value || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      pages.push({ id: String(page.id), title, text: text.slice(0, 6000), version: page.version?.number || null, isPolicy: sopRegex.test(title) });
    }
    return { pages, readable: true };
  } catch (err) {
    console.warn('Confluence lookup skipped:', err.message);
    return { pages: [], readable: false };
  }
}

/** Selects the pages relevant to one issue: pages that mention its key, plus policy pages. */
function pagesForIssue(allPages, issueKey) {
  const keyRe = new RegExp(`\\b${issueKey}\\b`);
  const out = [];
  for (const p of allPages) {
    const mentionsIssue = keyRe.test(p.title) || keyRe.test(p.text);
    if (mentionsIssue || p.isPolicy) {
      out.push({ id: p.id, title: p.title, excerpt: p.text.slice(0, 3000), version: p.version, mentionsIssue });
    }
  }
  return out.slice(0, 8);
}

async function getPrimaryConfluenceSpace(meter) {
  const spacesRes = await confluence(meter, route`/wiki/api/v2/spaces?limit=10`);
  if (!spacesRes.ok) {
    throw new Error(`Cannot list Confluence spaces you can access: HTTP ${spacesRes.status}`);
  }
  const spacesData = await spacesRes.json();
  const spaces = spacesData.results || [];
  const targetSpace =
    spaces.find((s) => s.status === 'current' && s.type === 'global') ||
    spaces.find((s) => s.status === 'current') ||
    spaces[0];
  if (!targetSpace) {
    throw new Error('No Confluence space you can write to was found on this site.');
  }
  return targetSpace;
}

async function createConfluencePage(meter, title, bodyHtml) {
  const targetSpace = await getPrimaryConfluenceSpace(meter);
  const createRes = await confluence(meter, route`/wiki/api/v2/pages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      spaceId: targetSpace.id,
      status: 'current',
      title,
      body: { representation: 'storage', value: bodyHtml }
    })
  });

  if (!createRes.ok) {
    const errText = await createRes.text();
    throw new Error(`Failed to create Confluence page: HTTP ${createRes.status} ${errText.slice(0, 200)}`);
  }

  const created = await createRes.json();
  return { pageId: created.id, title: created.title, spaceKey: targetSpace.key };
}

// ---------------------------------------------------------------------------------------
// Audits
// ---------------------------------------------------------------------------------------

async function auditIssue(rawIssueKey, frameworkId) {
  const meter = newMeter();
  const [rawIssue, statusCategoryById, conf, customControls] = await Promise.all([
    fetchIssue(meter, rawIssueKey),
    loadStatusCategories(meter),
    loadConfluencePages(meter),
    loadCustomControls()
  ]);
  const input = await toEngineInput(meter, rawIssue);
  const result = evaluateCompliance({
    ...input,
    statusCategoryById,
    confluencePages: pagesForIssue(conf.pages, input.issueKey),
    readable: { ...input.readable, confluence: conf.readable },
    frameworkId,
    customControls
  });
  return { ...result, apiCalls: meter.calls };
}

/** Resolves a fix version given as an id or a name. Returns { id, name } or null. */
async function resolveVersion(meter, projectKey, value) {
  if (!value) return null;
  const res = await jira(meter, route`/rest/api/3/project/${projectKey}/versions`);
  if (!res.ok) throw new Error(`Cannot read versions of ${projectKey}: HTTP ${res.status}`);
  const versions = await res.json();
  const v = String(value).trim();
  const found = (versions || []).find((x) => String(x.id) === v || x.name === v);
  if (!found) throw new Error(`Fix version "${v}" was not found in project ${projectKey}.`);
  return { id: String(found.id), name: found.name };
}

async function searchIssues(meter, jql, limit) {
  const issues = [];
  let token = null;
  let isLast = true;
  while (issues.length < limit) {
    const res = token
      ? await jira(meter, route`/rest/api/3/search/jql?jql=${jql}&maxResults=50&fields=${ISSUE_FIELDS}&expand=changelog&nextPageToken=${token}`)
      : await jira(meter, route`/rest/api/3/search/jql?jql=${jql}&maxResults=50&fields=${ISSUE_FIELDS}&expand=changelog`);
    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Jira search failed: HTTP ${res.status} ${errText.slice(0, 180)}`);
    }
    const data = await res.json();
    issues.push(...(data.issues || []));
    token = data.nextPageToken || null;
    isLast = data.isLast !== false && !token;
    if (isLast) break;
  }
  return { issues: issues.slice(0, limit), more: !isLast || issues.length > limit };
}

async function countIssues(meter, jql) {
  try {
    const res = await jira(meter, route`/rest/api/3/search/approximate-count`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jql })
    });
    if (!res.ok) return null;
    const data = await res.json();
    return typeof data.count === 'number' ? data.count : null;
  } catch (err) {
    return null;
  }
}

/**
 * Audits every issue in scope and returns the raw per-issue audits plus scope details.
 * Shared by the Release Radar and the auditor sample pack.
 */
async function scanProject(meter, rawProjectKey, frameworkId = 'SOC2', fixVersion = null) {
  const projectKey = assertValidProjectKey(rawProjectKey);
  const version = await resolveVersion(meter, projectKey, fixVersion);

  // Version ids are numeric, so the JQL never contains user-typed text.
  const jql = version
    ? `project = "${projectKey}" AND fixVersion = ${version.id} ORDER BY key ASC`
    : `project = "${projectKey}" ORDER BY updated DESC`;
  const limit = version ? RELEASE_SCAN_LIMIT : RECENT_SCAN_LIMIT;

  const [{ issues, more }, statusCategoryById, conf, customControls] = await Promise.all([
    searchIssues(meter, jql, limit),
    loadStatusCategories(meter),
    loadConfluencePages(meter),
    loadCustomControls()
  ]);
  const matched = more ? (await countIssues(meter, jql)) ?? issues.length : issues.length;

  // Convert issues in small parallel batches (some may need extra changelog/comment pages).
  const audits = [];
  for (let i = 0; i < issues.length; i += 10) {
    const batch = issues.slice(i, i + 10);
    const inputs = await Promise.all(batch.map((iss) => toEngineInput(meter, iss)));
    for (const input of inputs) {
      audits.push(
        evaluateCompliance({
          ...input,
          statusCategoryById,
          confluencePages: pagesForIssue(conf.pages, input.issueKey),
          readable: { ...input.readable, confluence: conf.readable },
          frameworkId,
          customControls
        })
      );
    }
  }

  return { projectKey, version, audits, matched, conf, customControls };
}

async function runProjectScan(rawProjectKey, frameworkId = 'SOC2', fixVersion = null) {
  const meter = newMeter();
  const { projectKey, version, audits, matched, conf, customControls } = await scanProject(meter, rawProjectKey, frameworkId, fixVersion);
  const summary = evaluateProjectRelease(projectKey, audits, frameworkId, {
    fixVersion: version ? version.name : null,
    matched,
    truncated: matched > audits.length
  });
  return {
    ...summary,
    scope: version ? 'release' : 'recent',
    confluenceReadable: conf.readable,
    confluenceSopsFound: conf.pages.filter((p) => p.isPolicy).length,
    confluenceSopTitles: conf.pages.filter((p) => p.isPolicy).map((p) => p.title),
    customControlCount: customControls.length,
    apiCalls: meter.calls
  };
}

/**
 * Builds the auditor sample pack: population of the release (or recent issues), a
 * reproducible sample drawn with the seed, and evidence for each sampled change.
 */
async function runSamplePack(rawProjectKey, { frameworkId = 'SOC2', fixVersion = null, seed = '', sampleSize = 25, completedOnly = true } = {}) {
  const meter = newMeter();
  const { projectKey, version, audits, matched } = await scanProject(meter, rawProjectKey, frameworkId, fixVersion);
  const scopeLabel = version ? `${projectKey} fix version ${version.name}` : `${projectKey} recently updated issues`;
  // Default seed names the scope and the day, so it is meaningful and easy to record.
  const defaultSeed = `${projectKey}-${version ? version.name : 'recent'}-${new Date().toISOString().slice(0, 10)}`;
  const sample = buildAuditSample(audits, {
    seed: String(seed || '').trim() || defaultSeed,
    sampleSize,
    completedOnly: completedOnly !== false,
    scope: scopeLabel
  });
  return {
    ...sample,
    projectKey,
    fixVersion: version ? version.name : null,
    coverage: { audited: audits.length, matched, truncated: matched > audits.length },
    apiCalls: meter.calls
  };
}

async function postJiraRemediationComment(rawIssueKey, auditResult) {
  const meter = newMeter();
  const issueKey = assertValidIssueKey(rawIssueKey);
  const res = await jira(meter, route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: buildRemediationCommentAdf(auditResult) })
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to post Jira comment on ${issueKey}: HTTP ${res.status} ${errText.slice(0, 180)}`);
  }
  const created = await res.json();
  return { commentId: created.id, issueKey };
}

function stampOf(iso) {
  return iso.replace(/[:.]/g, '-').slice(0, 19);
}

// ---------------------------------------------------------------------------------------
// UI Kit resolvers
// ---------------------------------------------------------------------------------------

resolver.define('getFrameworks', () => {
  return Object.values(FRAMEWORKS).map((f) => ({ id: f.id, name: f.name, industry: f.industry }));
});

resolver.define('evaluateIssue', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const audit = await auditIssue(rawKey, frameworkId);
  const history = await recordAuditHistory(audit.issueKey, audit);
  return { ...audit, ...history };
});

resolver.define('publishAuditToConfluence', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const auditResult = await auditIssue(rawKey, frameworkId);
  const title = `ComplianceGate Audit - ${auditResult.issueKey} (${auditResult.framework}) ${stampOf(auditResult.evaluatedAt)}`;
  const page = await createConfluencePage(newMeter(), title, buildConfluenceAuditHtml(auditResult));
  return { auditResult, page };
});

resolver.define('postRemediationChecklist', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const auditResult = await auditIssue(rawKey, frameworkId);
  const comment = await postJiraRemediationComment(auditResult.issueKey, auditResult);
  return { auditResult, comment };
});

resolver.define('seedDemoConfluenceSop', async () => {
  const stamp = new Date().toISOString().slice(0, 10);
  const title = `Release Change Management SOP (SOC2 / ISO-27001 / PCI-DSS) - ${stamp}`;
  const html = `
<h2>Release Change Management Standard Operating Procedure (SOP)</h2>
<p>Every production change tracked in Jira must meet these rules. ComplianceGate verifies the first three from Jira's own records.</p>
<ol>
  <li><strong>Independent approval (SOC 2 CC8.1 / ISO A.8.32 / PCI DSS 6.5):</strong> a person who is neither the assignee nor the reporter approves the change, by commenting "Approved" or moving it to an approval status.</li>
  <li><strong>Approve before completion:</strong> approval is recorded before the issue moves to Done and before the release date of its fix version.</li>
  <li><strong>Re-approve after material edits:</strong> if the summary, description or fix version changes after approval, the change must be approved again.</li>
  <li><strong>Document technical controls:</strong> encryption (AES-256 via KMS, TLS 1.3), access control (RBAC, MFA), audit logging to SIEM and a tested rollback plan are documented in a Confluence change record that names the Jira issue key.</li>
</ol>
`.trim();
  const page = await createConfluencePage(newMeter(), title, html);
  return { page };
});

resolver.define('getProjectVersions', async (req) => {
  const projectKey = assertValidProjectKey(req.payload?.projectKey || req.context?.extension?.project?.key);
  const meter = newMeter();
  const res = await jira(meter, route`/rest/api/3/project/${projectKey}/versions`);
  if (!res.ok) return [];
  const versions = await res.json();
  return (versions || [])
    .filter((v) => !v.archived)
    .map((v) => ({ id: String(v.id), name: v.name, released: Boolean(v.released), releaseDate: v.releaseDate || null }));
});

resolver.define('evaluateProjectRelease', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  return runProjectScan(projectKey, frameworkId, req.payload?.fixVersion || null);
});

resolver.define('publishProjectDossier', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const summary = await runProjectScan(projectKey, frameworkId, req.payload?.fixVersion || null);
  const scope = summary.fixVersion ? ` ${summary.fixVersion}` : '';
  const title = `ComplianceGate Release Dossier - ${summary.projectKey}${scope} (${summary.framework}) ${stampOf(summary.evaluatedAt)}`;
  const page = await createConfluencePage(newMeter(), title, buildProjectReleaseDossierHtml(summary));
  return { summary, page };
});

resolver.define('buildSamplePack', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  return runSamplePack(projectKey, req.payload || {});
});

resolver.define('publishSamplePack', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  const sample = await runSamplePack(projectKey, req.payload || {});
  const title = `ComplianceGate Audit Sample Pack - ${sample.scope} (seed ${sample.seed.slice(0, 40)}) ${stampOf(sample.generatedAt)}`;
  const page = await createConfluencePage(newMeter(), title, buildSamplePackHtml(sample));
  return { sample, page };
});

resolver.define('getCustomControls', async () => loadCustomControls());

resolver.define('saveCustomControl', async (req) => {
  const id = String(req.payload?.id || '').trim().toUpperCase().slice(0, 24);
  const title = String(req.payload?.title || '').trim().slice(0, 100);
  const keywords = String(req.payload?.keywords || '')
    .split(',')
    .map((k) => k.trim().toLowerCase())
    .filter((k) => k.length >= 2)
    .slice(0, 10);

  if (!id || !title || keywords.length === 0) {
    throw new Error('Control ID, title, and at least one comma-separated keyword are required.');
  }

  const existing = await loadCustomControls();
  const updated = [...existing.filter((c) => c.id !== id), { id, title, keywords }].slice(0, 10);
  await kvs.set(CUSTOM_CONTROLS_KEY, updated);
  return updated;
});

resolver.define('deleteCustomControl', async (req) => {
  const id = String(req.payload?.id || '').trim().toUpperCase();
  const updated = (await loadCustomControls()).filter((c) => c.id !== id);
  await kvs.set(CUSTOM_CONTROLS_KEY, updated);
  return updated;
});

export const handler = resolver.getDefinitions();

// ---------------------------------------------------------------------------------------
// Rovo agent actions and Atlassian MCP tools (rovo:mcp). They run as the invoking user.
// ---------------------------------------------------------------------------------------

export async function auditIssueAction(payload) {
  try {
    return await auditIssue(payload?.issueKey, payload?.frameworkId || 'SOC2');
  } catch (err) {
    return { error: err.message };
  }
}

export async function auditProjectReleaseAction(payload) {
  try {
    return await runProjectScan(payload?.projectKey, payload?.frameworkId || 'SOC2', payload?.fixVersion || null);
  } catch (err) {
    return { error: err.message };
  }
}

export async function publishConfluenceReportAction(payload) {
  try {
    const auditResult = await auditIssue(payload?.issueKey, payload?.frameworkId || 'SOC2');
    const title = `ComplianceGate Audit - ${auditResult.issueKey} (${auditResult.framework}) ${stampOf(auditResult.evaluatedAt)}`;
    const page = await createConfluencePage(newMeter(), title, buildConfluenceAuditHtml(auditResult));
    return {
      message: `Published audit report for ${auditResult.issueKey} (Verdict: ${auditResult.verdict}, evidence score ${auditResult.score}/100)`,
      page,
      verdict: auditResult.verdict,
      verdictReason: auditResult.verdictReason,
      evidenceFingerprint: auditResult.evidenceFingerprint
    };
  } catch (err) {
    return { error: err.message };
  }
}

export async function addRemediationChecklistAction(payload) {
  try {
    const auditResult = await auditIssue(payload?.issueKey, payload?.frameworkId || 'SOC2');
    const comment = await postJiraRemediationComment(auditResult.issueKey, auditResult);
    return {
      message: `Posted remediation checklist comment (${comment.commentId}) on ${auditResult.issueKey}`,
      comment,
      score: auditResult.score,
      verdict: auditResult.verdict
    };
  } catch (err) {
    return { error: err.message };
  }
}

export async function buildAuditSampleAction(payload) {
  try {
    const sample = await runSamplePack(payload?.projectKey, {
      frameworkId: payload?.frameworkId || 'SOC2',
      fixVersion: payload?.fixVersion || null,
      seed: payload?.seed || '',
      sampleSize: payload?.sampleSize || 25,
      completedOnly: payload?.completedOnly !== false && payload?.completedOnly !== 'false'
    });
    // Keep the MCP/Rovo response compact: the population list is summarised by its fingerprint.
    const { population, ...rest } = sample;
    return { ...rest, populationKeys: population.map((p) => p.issueKey) };
  } catch (err) {
    return { error: err.message };
  }
}

// ---------------------------------------------------------------------------------------
// Workflow validator (jira:workflowValidator)
//
// Added to a transition such as "Done", it turns the audit into a gate: Jira refuses the
// transition unless someone other than the assignee and reporter approved the change, the
// approval is not stale, and the ticket does not state a critical risk.
// ---------------------------------------------------------------------------------------

export async function validateIndependentApproval(args) {
  try {
    const meter = newMeter('app');
    const issueKey = assertValidIssueKey(args?.issue?.key);
    const [rawIssue, statusCategoryById] = await Promise.all([fetchIssue(meter, issueKey), loadStatusCategories(meter)]);
    const input = await toEngineInput(meter, rawIssue);
    // The issue is not Done yet while the validator runs, so CHG-2 is PENDING by design.
    const audit = evaluateCompliance({ ...input, statusCategoryById, confluencePages: [], frameworkId: 'SOC2' });
    const chg = Object.fromEntries(audit.controls.filter((c) => c.kind === 'evidence').map((c) => [c.id, c]));

    if (audit.verdict === 'BLOCKED_CRITICAL_RISK') {
      return { result: false, errorMessage: `ComplianceGate: ${audit.verdictReason} Resolve it before completing ${issueKey}.` };
    }
    if (chg['CHG-1'].status !== 'VERIFIED') {
      return {
        result: false,
        errorMessage: `ComplianceGate: ${issueKey} has no independent approval. ${chg['CHG-1'].recommendation}`
      };
    }
    if (chg['CHG-3'].status === 'STALE') {
      return { result: false, errorMessage: `ComplianceGate: approval is stale. ${chg['CHG-3'].recommendation}` };
    }
    if (chg['CHG-3'].status === 'UNKNOWN') {
      return { result: false, errorMessage: 'ComplianceGate: the issue history could not be read, so the approval cannot be verified.' };
    }
    return { result: true };
  } catch (err) {
    // Fail closed: a gate that silently passes on errors is not a gate.
    return { result: false, errorMessage: `ComplianceGate could not verify the approval: ${err.message}` };
  }
}
