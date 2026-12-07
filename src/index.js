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
  buildRemediationCommentAdf
} from './compliance/engine.js';

const resolver = new Resolver();
const CUSTOM_CONTROLS_KEY = 'policy:custom-controls';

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
  let previousEvaluatedAt = null;
  try {
    const prev = await kvs.get(historyKey);
    if (prev && typeof prev.score === 'number') {
      previousScore = prev.score;
      previousEvaluatedAt = prev.evaluatedAt || null;
    }
    await kvs.set(historyKey, {
      score: auditResult.score,
      verdict: auditResult.verdict,
      evaluatedAt: auditResult.evaluatedAt
    });
  } catch (err) {
    console.warn('KVS history update skipped:', err.message);
  }
  return {
    previousScore,
    previousEvaluatedAt,
    scoreDelta: previousScore === null ? null : auditResult.score - previousScore
  };
}

async function searchConfluenceSops(issueKey) {
  const pages = [];
  const sopRegex = /\b(sop|soc\s?2|hipaa|iso|pci|compliance|policy|governance|security)\b/i;
  try {
    // Use Confluence REST API v2 Pages endpoint for strongly-consistent, zero-index-lag SOP reading
    const v2Res = await api
      .asApp()
      .requestConfluence(route`/wiki/api/v2/pages?limit=20&status=current&sort=-modified-date&body-format=storage`);

    if (v2Res.ok) {
      const v2Data = await v2Res.json();
      for (const page of v2Data.results || []) {
        const title = page.title || '';
        if (title.startsWith('ComplianceGate Audit') || title.startsWith('ComplianceGate Release Dossier')) {
          continue;
        }
        const rawHtml = page.body?.storage?.value || '';
        const plainExcerpt = rawHtml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        const matchesIssue = issueKey && (title.includes(issueKey) || plainExcerpt.includes(issueKey));
        const matchesSop = sopRegex.test(title) || sopRegex.test(plainExcerpt);

        if (matchesIssue || matchesSop) {
          pages.push({
            id: String(page.id),
            title,
            excerpt: plainExcerpt.slice(0, 1200),
            mentionsIssue: Boolean(matchesIssue)
          });
        }
        if (pages.length >= 5) break;
      }
    } else {
      console.warn(`Confluence v2 pages returned HTTP ${v2Res.status}`);
    }
  } catch (err) {
    console.warn('Confluence SOP lookup skipped:', err.message);
  }
  return pages;
}

async function fetchIssueWithContext(rawIssueKey, prefetchedConfluencePages = null) {
  const issueKey = assertValidIssueKey(rawIssueKey);
  const issueRes = await api
    .asApp()
    .requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description,labels,comment`);

  if (!issueRes.ok) {
    throw new Error(`Failed to fetch Jira issue ${issueKey}: HTTP ${issueRes.status}`);
  }
  const issue = await issueRes.json();
  const fields = issue.fields || {};

  const summary = fields.summary || '';
  const descriptionText = extractPlainTextFromAdf(fields.description);
  const commentsText = (fields.comment?.comments || [])
    .map((c) => extractPlainTextFromAdf(c.body))
    .join(' ');
  const labels = fields.labels || [];
  const confluencePages =
    prefetchedConfluencePages !== null ? prefetchedConfluencePages : await searchConfluenceSops(issueKey);

  return { issueKey, summary, descriptionText, commentsText, labels, confluencePages };
}

async function getPrimaryConfluenceSpace() {
  const spacesRes = await api.asApp().requestConfluence(route`/wiki/api/v2/spaces?limit=5`);
  if (!spacesRes.ok) {
    throw new Error(`Cannot list Confluence spaces: HTTP ${spacesRes.status}`);
  }
  const spacesData = await spacesRes.json();
  const targetSpace = (spacesData.results || []).find((s) => s.status === 'current') || spacesData.results?.[0];
  if (!targetSpace) {
    throw new Error('No Confluence space found on this site.');
  }
  return targetSpace;
}

async function createConfluencePage(title, bodyHtml) {
  const targetSpace = await getPrimaryConfluenceSpace();
  const createRes = await api.asApp().requestConfluence(route`/wiki/api/v2/pages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      spaceId: targetSpace.id,
      status: 'current',
      title,
      body: {
        representation: 'storage',
        value: bodyHtml
      }
    })
  });

  if (!createRes.ok) {
    const errText = await createRes.text();
    throw new Error(`Failed to create Confluence page: HTTP ${createRes.status} ${errText.slice(0, 200)}`);
  }

  const created = await createRes.json();
  return {
    pageId: created.id,
    title: created.title,
    spaceKey: targetSpace.key
  };
}

async function runProjectScan(rawProjectKey, frameworkId = 'SOC2') {
  const projectKey = assertValidProjectKey(rawProjectKey);
  const jql = `project = "${projectKey}" ORDER BY updated DESC`;

  const searchRes = await api
    .asApp()
    .requestJira(route`/rest/api/3/search/jql?jql=${jql}&maxResults=25&fields=summary,description,labels,comment`);

  if (!searchRes.ok) {
    const errText = await searchRes.text();
    throw new Error(`Failed to search Jira project ${projectKey}: HTTP ${searchRes.status} ${errText.slice(0, 180)}`);
  }

  const data = await searchRes.json();
  const rawIssues = data.issues || [];
  const [confluencePages, customControls] = await Promise.all([
    searchConfluenceSops(null),
    loadCustomControls()
  ]);

  const audits = rawIssues.map((issue) => {
    const fields = issue.fields || {};
    return evaluateCompliance({
      issueKey: issue.key,
      summary: fields.summary || '',
      descriptionText: extractPlainTextFromAdf(fields.description),
      commentsText: (fields.comment?.comments || []).map((c) => extractPlainTextFromAdf(c.body)).join(' '),
      labels: fields.labels || [],
      confluencePages,
      frameworkId,
      customControls
    });
  });

  const summary = evaluateProjectRelease(projectKey, audits, frameworkId);
  return {
    ...summary,
    confluenceSopsFound: confluencePages.length,
    confluenceSopTitles: confluencePages.map((p) => p.title),
    customControlCount: customControls.length
  };
}

async function postJiraRemediationComment(rawIssueKey, auditResult) {
  const issueKey = assertValidIssueKey(rawIssueKey);
  const bodyAdf = buildRemediationCommentAdf(auditResult);

  const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: bodyAdf })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to post Jira comment on ${issueKey}: HTTP ${res.status} ${errText.slice(0, 180)}`);
  }
  const created = await res.json();
  return { commentId: created.id, issueKey };
}

// === UI KIT RESOLVERS ===

resolver.define('getFrameworks', () => {
  return Object.values(FRAMEWORKS).map((f) => ({ id: f.id, name: f.name, industry: f.industry }));
});

resolver.define('evaluateIssue', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const [ctx, customControls] = await Promise.all([
    fetchIssueWithContext(rawKey),
    loadCustomControls()
  ]);
  const audit = evaluateCompliance({ ...ctx, frameworkId, customControls });
  const history = await recordAuditHistory(ctx.issueKey, audit);
  return { ...audit, ...history };
});

resolver.define('publishAuditToConfluence', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const [ctx, customControls] = await Promise.all([
    fetchIssueWithContext(rawKey),
    loadCustomControls()
  ]);
  const auditResult = evaluateCompliance({ ...ctx, frameworkId, customControls });
  const stamp = auditResult.evaluatedAt.replace(/[:.]/g, '-').slice(0, 19);
  const title = `ComplianceGate Audit - ${auditResult.issueKey} (${auditResult.framework}) ${stamp}`;
  const page = await createConfluencePage(title, buildConfluenceAuditHtml(auditResult));
  return { auditResult, page };
});

resolver.define('postRemediationChecklist', async (req) => {
  const rawKey = req.payload?.issueKey || req.context?.extension?.issue?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const [ctx, customControls] = await Promise.all([
    fetchIssueWithContext(rawKey),
    loadCustomControls()
  ]);
  const auditResult = evaluateCompliance({ ...ctx, frameworkId, customControls });
  const comment = await postJiraRemediationComment(ctx.issueKey, auditResult);
  return { auditResult, comment };
});

resolver.define('seedDemoConfluenceSop', async () => {
  const stamp = new Date().toISOString().slice(0, 10);
  const title = `Enterprise Release Compliance SOP (SOC2 / HIPAA / ISO-27001 / PCI-DSS) - ${stamp}`;
  const html = `
<h2>Enterprise Release Compliance Standard Operating Procedure (SOP)</h2>
<p>This governance policy defines mandatory technical controls verified by <strong>ComplianceGate</strong> across Jira and Confluence before production release.</p>
<ul>
  <li><strong>Access Control (SOC2 CC6.1 / HIPAA 164.312(a) / PCI REQ-8.3):</strong> Enforce OAuth2, RBAC, MFA, and least privilege access control on all production services.</li>
  <li><strong>Encryption &amp; Data Protection (SOC2 A1.2 / HIPAA 164.312(e) / ISO A.8.24 / PCI REQ-3.5):</strong> All ePHI, PII, and PAN must use AES-256 encryption at rest via KMS/HSM and TLS 1.3 in transit.</li>
  <li><strong>Audit Logging &amp; Retention (SOC2 CC7.2 / HIPAA 164.312(b) / ISO A.8.15 / PCI REQ-10.2):</strong> Enable immutable audit log telemetry shipped to SIEM with alerting and retention.</li>
  <li><strong>Hardening &amp; Change Management (SOC2 CC8.1 / ISO A.8.9 / ISO A.8.32 / HIPAA 164.308(a)):</strong> Apply CIS benchmark hardening baselines via Terraform IaC, conduct independent peer review approval, verify in staging, and maintain a tested disaster recovery rollback plan.</li>
</ul>
`.trim();
  const page = await createConfluencePage(title, html);
  return { page };
});

resolver.define('evaluateProjectRelease', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  return runProjectScan(projectKey, frameworkId);
});

resolver.define('publishProjectDossier', async (req) => {
  const projectKey = req.payload?.projectKey || req.context?.extension?.project?.key;
  const frameworkId = req.payload?.frameworkId || 'SOC2';
  const summary = await runProjectScan(projectKey, frameworkId);
  const stamp = summary.evaluatedAt.replace(/[:.]/g, '-').slice(0, 19);
  const title = `ComplianceGate Release Dossier - ${summary.projectKey} (${summary.framework}) ${stamp}`;
  const page = await createConfluencePage(title, buildProjectReleaseDossierHtml(summary));
  return { summary, page };
});

resolver.define('getCustomControls', async () => {
  return loadCustomControls();
});

resolver.define('saveCustomControl', async (req) => {
  const id = String(req.payload?.id || '').trim().toUpperCase().slice(0, 24);
  const title = String(req.payload?.title || '').trim().slice(0, 100);
  const rawKw = String(req.payload?.keywords || '');
  const keywords = rawKw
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
  const existing = await loadCustomControls();
  const updated = existing.filter((c) => c.id !== id);
  await kvs.set(CUSTOM_CONTROLS_KEY, updated);
  return updated;
});

export const handler = resolver.getDefinitions();

// === ROVO AGENT & ATLASSIAN MCP (rovo:mcp) ACTION HANDLERS ===

export async function auditIssueAction(payload) {
  try {
    const frameworkId = payload?.frameworkId || 'SOC2';
    const [ctx, customControls] = await Promise.all([
      fetchIssueWithContext(payload?.issueKey),
      loadCustomControls()
    ]);
    return evaluateCompliance({ ...ctx, frameworkId, customControls });
  } catch (err) {
    return { error: err.message };
  }
}

export async function auditProjectReleaseAction(payload) {
  try {
    const frameworkId = payload?.frameworkId || 'SOC2';
    return await runProjectScan(payload?.projectKey, frameworkId);
  } catch (err) {
    return { error: err.message };
  }
}

export async function publishConfluenceReportAction(payload) {
  try {
    const frameworkId = payload?.frameworkId || 'SOC2';
    const [ctx, customControls] = await Promise.all([
      fetchIssueWithContext(payload?.issueKey),
      loadCustomControls()
    ]);
    const auditResult = evaluateCompliance({ ...ctx, frameworkId, customControls });
    const stamp = auditResult.evaluatedAt.replace(/[:.]/g, '-').slice(0, 19);
    const title = `ComplianceGate Audit - ${auditResult.issueKey} (${auditResult.framework}) ${stamp}`;
    const page = await createConfluencePage(title, buildConfluenceAuditHtml(auditResult));
    return {
      message: `Published audit report for ${auditResult.issueKey} (Score: ${auditResult.score}/100, Verdict: ${auditResult.verdict})`,
      page,
      auditResult
    };
  } catch (err) {
    return { error: err.message };
  }
}

export async function addRemediationChecklistAction(payload) {
  try {
    const frameworkId = payload?.frameworkId || 'SOC2';
    const [ctx, customControls] = await Promise.all([
      fetchIssueWithContext(payload?.issueKey),
      loadCustomControls()
    ]);
    const auditResult = evaluateCompliance({ ...ctx, frameworkId, customControls });
    const comment = await postJiraRemediationComment(ctx.issueKey, auditResult);
    return {
      message: `Posted remediation checklist comment (${comment.commentId}) on ${ctx.issueKey}`,
      comment,
      score: auditResult.score,
      verdict: auditResult.verdict
    };
  } catch (err) {
    return { error: err.message };
  }
}
