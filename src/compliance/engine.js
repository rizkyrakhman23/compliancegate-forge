/**
 * ComplianceGate Core Audit Engine v3.0 — "Proof, not claims"
 *
 * v2 scored a ticket by counting compliance keywords in its text. That let anyone pass an
 * audit by typing "RBAC encryption audit log", and it even let ComplianceGate's own
 * remediation checklist comment raise the score it was criticising.
 *
 * v3 separates two kinds of input:
 *
 *   1. SYSTEM RECORDS (evidence) — facts Jira itself recorded and a user cannot retype:
 *      who commented or transitioned the issue, when, the status history (changelog),
 *      the assignee and reporter, fix versions and their release dates. Change-management
 *      controls (SOC 2 CC8.1, ISO/IEC 27001 A.8.32, PCI DSS 6.5) are decided ONLY from these.
 *
 *   2. CLAIMS — words people typed in the summary, description, labels or comments.
 *      Claims are shown so reviewers know what was asserted, but they never earn a PASS.
 *      A technical control (encryption, access control, logging...) counts as DOCUMENTED
 *      only when a Confluence page that references the issue says so.
 *
 * Every function here is pure (no network calls) so the whole engine is unit-testable.
 */

import { createHash } from 'crypto';

// ---------------------------------------------------------------------------------------
// Framework catalogue. Technical controls are documentation checks (weight 7 each).
// ---------------------------------------------------------------------------------------

export const FRAMEWORKS = {
  SOC2: {
    id: 'SOC2',
    name: 'SOC 2 Type II (Fintech & SaaS)',
    industry: 'Fintech / Cloud SaaS',
    changeControlRef: 'SOC 2 CC8.1',
    controls: [
      { id: 'CC6.1', title: 'Access Control & Least Privilege', keywords: ['rbac', 'oauth', 'iam', 'permission', 'least privilege', 'mfa', 'access control', 'role-based'] },
      { id: 'CC7.2', title: 'Audit Logging & Anomaly Monitoring', keywords: ['audit log', 'telemetry', 'siem', 'monitoring', 'alerting', 'immutable log', 'trace'] },
      { id: 'A1.2', title: 'Encryption & Data Protection', keywords: ['encryption', 'tls', 'aes-256', 'aes', 'kms', 'hsm', 'data protection', 'masking'] },
      { id: 'CC7.1', title: 'Testing & Rollback Readiness', keywords: ['staging', 'canary', 'rollback', 'test plan', 'qa', 'regression'] }
    ]
  },
  HIPAA: {
    id: 'HIPAA',
    name: 'HIPAA Security Rule (Healthcare & MedTech)',
    industry: 'Healthcare / MedTech',
    changeControlRef: 'Change approval (HIPAA Security Rule program)',
    controls: [
      { id: '164.312(a)', title: 'ePHI Access Control & Unique User ID', keywords: ['ephi', 'phi', 'rbac', 'mfa', 'unique user', 'session timeout', 'access control', 'oauth'] },
      { id: '164.312(b)', title: 'Audit Controls & Access Trails', keywords: ['audit log', 'audit trail', 'immutable', 'retention', 'access log', 'siem'] },
      { id: '164.312(e)', title: 'Transmission & Storage Encryption', keywords: ['encryption', 'tls', 'aes-256', 'aes', 'kms', 'https', 'baa'] },
      { id: '164.308(a)', title: 'Risk Analysis & Incident Contingency', keywords: ['risk analysis', 'backup', 'disaster recovery', 'incident response', 'rollback', 'contingency'] }
    ]
  },
  ISO27001: {
    id: 'ISO27001',
    name: 'ISO/IEC 27001:2022 (Enterprise Security)',
    industry: 'Enterprise / Regulated Tech',
    changeControlRef: 'ISO/IEC 27001 A.8.32',
    controls: [
      { id: 'A.8.9', title: 'Configuration & Hardening Management', keywords: ['hardening', 'baseline', 'configuration', 'terraform', 'iac', 'cis benchmark'] },
      { id: 'A.8.15', title: 'Logging & Evidence Retention', keywords: ['audit log', 'evidence', 'retention', 'siem', 'timestamp', 'logging'] },
      { id: 'A.8.24', title: 'Use of Cryptography', keywords: ['cryptography', 'encryption', 'tls', 'kms', 'certificate', 'key rotation', 'aes'] },
      { id: 'A.8.29', title: 'Security Testing in Development', keywords: ['security test', 'sast', 'dast', 'penetration test', 'qa', 'staging'] }
    ]
  },
  PCIDSS: {
    id: 'PCIDSS',
    name: 'PCI-DSS 4.0 (Payments & Banking)',
    industry: 'Banking / Payments',
    changeControlRef: 'PCI DSS 6.5',
    controls: [
      { id: 'REQ-3.5', title: 'Protect Stored Account Data (PAN/Tokenization)', keywords: ['tokenization', 'pan', 'encryption', 'aes-256', 'kms', 'hsm', 'vault', 'masking'] },
      { id: 'REQ-6.2', title: 'Secure Development & Code Review', keywords: ['sast', 'dast', 'dependency scan', 'pentest', 'security review', 'code review'] },
      { id: 'REQ-8.3', title: 'Strong Authentication & MFA', keywords: ['mfa', 'rbac', 'oauth', 'strong auth', 'least privilege', 'iam', 'credential'] },
      { id: 'REQ-10.2', title: 'Audit Logs for Cardholder Data Access', keywords: ['audit log', 'siem', 'tamper-evident', 'logging', 'alerting', 'retention'] }
    ]
  }
};

// Weights: change-management evidence is worth 72 points, documentation 28 (4 x 7).
export const CHANGE_WEIGHTS = { approval: 32, timing: 20, integrity: 20 };
export const DOC_WEIGHT = 7;

// Marker that every ComplianceGate-generated text starts with. Anything carrying it is our
// own output and must never be read back as evidence or as a risk statement.
export const APP_MARKER = 'ComplianceGate';
const APP_TEXT_RE = /^\s*ComplianceGate (Remediation Checklist|Audit Report|Release (Audit )?Dossier)/i;

// Fields whose change after an approval means the approver signed off on something different.
const MATERIAL_FIELDS = new Set(['summary', 'description', 'fix version', 'fixversions', 'environment']);

export const ANTI_PATTERNS = [
  {
    id: 'RISK-BYPASS-REVIEW',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Bypassed Peer Review or Approval Gate',
    pattern: /\b(skip(?:ped|ping)?|bypass(?:ed|ing)?|without|no)\s+(peer\s+)?(review|approval|qa|sign-?off|testing)\b/i,
    remediation: 'Remove review bypass and document an independent peer review or CAB approval.'
  },
  {
    id: 'RISK-PLAINTEXT-DATA',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Plaintext Sensitive Data or Hardcoded Secret',
    pattern: /\b(plaintext\s+(password|secret|token|phi|ephi|pii|pan|card)|hardcoded\s+(secret|key|password|token|credential))\b/i,
    remediation: 'Store credentials in a KMS/vault and encrypt all PII/ePHI/PAN in transit and at rest.'
  },
  {
    id: 'RISK-DISABLED-CONTROL',
    severity: 'CRITICAL',
    penalty: 25,
    title: 'Disabled Security Control (Auth/Encryption/Logging)',
    // "tls"/"ssl" followed by a version number ("disable TLS 1.0/1.1", "remove SSLv3") is hardening,
    // not a disabled control, so the negative lookahead skips it.
    pattern: /\b(disable(?:d|s|ing)?|turn(?:ed)?\s+off|remove(?:d)?|no)\s+(auth(?:entication)?|rbac|mfa|tls(?!\s*v?\d)|ssl(?!\s*v?\d)|encryption|audit\s+log(?:ging)?|logging|rollback)\b/i,
    remediation: 'Re-enable mandatory security controls or obtain a formal time-bound risk exception.'
  },
  {
    id: 'RISK-UNRESOLVED-TODO',
    severity: 'HIGH',
    penalty: 10,
    title: 'Unresolved Security/Compliance TODO',
    pattern: /\b(todo|fixme|tbd)\b[^.\n]{0,45}\b(security|encrypt\w*|auth\w*|audit\w*|compliance|hipaa|soc2|pci|rollback)\b/i,
    remediation: 'Resolve all security/compliance TODO items before release sign-off.'
  }
];

// ---------------------------------------------------------------------------------------
// Small helpers (input validation, escaping, text extraction)
// ---------------------------------------------------------------------------------------

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,19}-\d{1,7}$/;
const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{0,19}$/;

export function assertValidIssueKey(issueKey) {
  if (typeof issueKey !== 'string' || !ISSUE_KEY_RE.test(issueKey.trim())) {
    throw new Error(`Invalid Jira issue key format: "${String(issueKey || '')}"`);
  }
  return issueKey.trim();
}

export function assertValidProjectKey(projectKey) {
  if (typeof projectKey !== 'string' || !PROJECT_KEY_RE.test(projectKey.trim())) {
    throw new Error(`Invalid Jira project key format: "${String(projectKey || '')}"`);
  }
  return projectKey.trim();
}

export function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Flattens Atlassian Document Format (ADF) into plain text. Quoted blocks are skipped so a
 *  person quoting someone else's "Approved" does not count as their own approval. */
export function extractPlainTextFromAdf(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(extractPlainTextFromAdf).join(' ');
  if (node.type === 'blockquote') return '';
  let out = node.text ? `${node.text} ` : '';
  if (Array.isArray(node.content)) {
    out += node.content.map(extractPlainTextFromAdf).join(' ');
  }
  return out;
}

/** True when text was produced by ComplianceGate itself (checklist comments, reports). */
export function isAppGeneratedText(text) {
  return APP_TEXT_RE.test(String(text || ''));
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isNegatedMatch(text, matchIndex) {
  const prefix = text.slice(Math.max(0, matchIndex - 60), matchIndex).toLowerCase();
  // Negation word anywhere in the same clause before the keyword ("did not have time for encryption").
  const clause = prefix.split(/[.;!?\n]/).pop();
  return /\b(no|not|without|skip|skipped|skipping|disable|disabled|bypass|bypassed|lacks?|missing|todo:?|never|didn't|did not|won't|haven't|has not|have not)\b/.test(clause);
}

function extractSnippet(text, index, length) {
  const start = Math.max(0, index - 30);
  const end = Math.min(text.length, index + length + 45);
  const raw = text.slice(start, end).replace(/\s+/g, ' ').trim();
  return `${start > 0 ? '...' : ''}${raw}${end < text.length ? '...' : ''}`;
}

function toTime(value) {
  const t = Date.parse(value || '');
  return Number.isNaN(t) ? null : t;
}

/** SHA-256 over a canonical (key-sorted) JSON form, so the same evidence always hashes the same. */
export function fingerprint(value) {
  const canonical = (v) => {
    if (Array.isArray(v)) return v.map(canonical);
    if (v && typeof v === 'object') {
      return Object.keys(v)
        .sort()
        .reduce((acc, k) => {
          acc[k] = canonical(v[k]);
          return acc;
        }, {});
    }
    return v;
  };
  return createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
}

// ---------------------------------------------------------------------------------------
// Risk statements (still read from human text, but never from ComplianceGate's own output)
// ---------------------------------------------------------------------------------------

export function detectRiskFlags(sources) {
  const flags = [];
  const seen = new Set();

  for (const src of sources) {
    const text = src.text || '';
    if (isAppGeneratedText(text)) continue;
    for (const rule of ANTI_PATTERNS) {
      const m = rule.pattern.exec(text);
      if (m && !seen.has(rule.id)) {
        seen.add(rule.id);
        flags.push({
          id: rule.id,
          severity: rule.severity,
          penalty: rule.penalty,
          title: rule.title,
          source: src.label,
          matchedText: m[0],
          snippet: extractSnippet(text, m.index, m[0].length),
          remediation: rule.remediation
        });
      }
    }
  }
  return flags;
}

function findKeyword(sources, keywords) {
  for (const kw of keywords) {
    const re = new RegExp(`\\b${escapeRegExp(kw)}\\b`, 'gi');
    for (const src of sources) {
      const text = src.text || '';
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(text)) !== null) {
        if (!isNegatedMatch(text, match.index)) {
          return { keyword: kw, source: src.label, snippet: extractSnippet(text, match.index, match[0].length), pageId: src.pageId, version: src.version };
        }
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------
// Evidence extraction from system records
// ---------------------------------------------------------------------------------------

const APPROVAL_RE = /\b(approved|approve|lgtm|signed[- ]off|sign[- ]off granted)\b/i;
const APPROVAL_NEGATION_RE = /\b(not|never|no|un|pending|awaiting|await|waiting|needs?|requires?|request(?:ing)?|please|can you|could you|if)\b[^.!?\n]{0,25}$/i;
const REVOKE_RE = /\b(revoke[sd]?|approval withdrawn|unapprove[sd]?|rejected)\b/i;

/** Normalises the comment list. Older callers may only pass a flat commentsText string; such
 *  text has no author, so it can be shown as a claim but can never be an approval. */
function normaliseComments(comments, commentsText) {
  if (Array.isArray(comments)) return comments;
  if (commentsText) return [{ id: 'legacy', authorId: null, authorType: 'unknown', created: null, text: commentsText }];
  return [];
}

/**
 * Returns approval events found in human comments and in status transitions.
 * Each event: { kind, authorId, authorName, at, ref, revoked }
 */
export function extractApprovals({ comments = [], changelog = [] }) {
  const events = [];

  for (const c of comments) {
    const text = String(c.text || '');
    if (!c.authorId || c.authorType === 'app' || isAppGeneratedText(text)) continue;
    const at = toTime(c.created);
    if (at === null) continue;
    const m = APPROVAL_RE.exec(text);
    const revoke = REVOKE_RE.test(text);
    if (m && !APPROVAL_NEGATION_RE.test(text.slice(0, m.index))) {
      events.push({ kind: 'comment', authorId: c.authorId, authorName: c.authorName || c.authorId, at, ref: `comment ${c.id}`, revoked: false });
    } else if (revoke) {
      events.push({ kind: 'revoke', authorId: c.authorId, authorName: c.authorName || c.authorId, at, ref: `comment ${c.id}`, revoked: true });
    }
  }

  for (const h of changelog) {
    if (!h.authorId || h.authorType === 'app') continue;
    const at = toTime(h.created);
    if (at === null) continue;
    for (const item of h.items || []) {
      const field = String(item.field || item.fieldId || '').toLowerCase();
      if (field === 'status' && /approv/i.test(item.toString || '')) {
        events.push({ kind: 'transition', authorId: h.authorId, authorName: h.authorName || h.authorId, at, ref: `moved to "${item.toString}"`, revoked: false });
      }
    }
  }

  // A later "revoked" from the same person cancels that person's earlier approvals.
  events.sort((a, b) => a.at - b.at);
  const active = [];
  for (const e of events) {
    if (e.revoked) {
      for (const prev of active) if (prev.authorId === e.authorId) prev.cancelledAt = e.at;
    } else {
      active.push({ ...e });
    }
  }
  return active.filter((e) => !e.cancelledAt);
}

/** Time the issue last entered a Done-category status, from the changelog. */
export function findCompletionTime({ changelog = [], statusCategoryById = null, currentStatusName = '', currentCategory = '' }) {
  let doneAt = null;
  for (const h of changelog) {
    const at = toTime(h.created);
    if (at === null) continue;
    for (const item of h.items || []) {
      if (String(item.field || item.fieldId || '').toLowerCase() !== 'status') continue;
      const toCategory = statusCategoryById && item.to ? statusCategoryById[String(item.to)] : null;
      const isDone =
        toCategory === 'done' ||
        (!toCategory && currentCategory === 'done' && item.toString === currentStatusName);
      if (isDone && (doneAt === null || at > doneAt)) doneAt = at;
    }
  }
  return doneAt;
}

/** Time of the last edit to a field that changes what was approved. */
export function findLastMaterialChange(changelog = []) {
  let last = null;
  for (const h of changelog) {
    const at = toTime(h.created);
    if (at === null) continue;
    for (const item of h.items || []) {
      const field = String(item.field || item.fieldId || '').toLowerCase();
      if (MATERIAL_FIELDS.has(field)) {
        if (last === null || at > last.at) last = { at, field: item.field || item.fieldId, by: h.authorName || h.authorId };
      }
    }
  }
  return last;
}

function iso(t) {
  return t === null || t === undefined ? null : new Date(t).toISOString();
}

// ---------------------------------------------------------------------------------------
// Main evaluation
// ---------------------------------------------------------------------------------------

/**
 * Evaluates one Jira issue.
 *
 * @param {object} input
 * @param {string} input.issueKey
 * @param {string} [input.summary]            claim text
 * @param {string} [input.descriptionText]    claim text
 * @param {Array}  [input.comments]           [{ id, authorId, authorName, authorType, created, text }]
 * @param {string} [input.commentsText]       legacy flat text (claims only)
 * @param {string[]} [input.labels]           claim text
 * @param {string|null} [input.assigneeId]
 * @param {string|null} [input.reporterId]
 * @param {string} [input.statusName]
 * @param {string} [input.statusCategory]     'new' | 'indeterminate' | 'done'
 * @param {Array}  [input.changelog]          [{ authorId, authorName, authorType, created, items:[{field,to,toString}] }]
 * @param {object} [input.statusCategoryById] { '10001': 'done', ... }
 * @param {Array}  [input.fixVersions]        [{ name, released, releaseDate }]
 * @param {Array}  [input.confluencePages]    [{ id, title, excerpt, mentionsIssue, version }]
 * @param {object} [input.readable]           { changelog, comments, confluence } — false means the
 *                                            user could not read that source (permission / error)
 */
export function evaluateCompliance({
  issueKey,
  summary = '',
  descriptionText = '',
  comments,
  commentsText = '',
  labels = [],
  assigneeId = null,
  assigneeName = null,
  reporterId = null,
  statusName = '',
  statusCategory = '',
  changelog,
  statusCategoryById = null,
  fixVersions = [],
  confluencePages = [],
  frameworkId = 'SOC2',
  customControls = [],
  readable = {}
}) {
  const framework = FRAMEWORKS[frameworkId] || FRAMEWORKS.SOC2;
  const commentList = normaliseComments(comments, commentsText);
  const humanComments = commentList.filter((c) => c.authorType !== 'app' && !isAppGeneratedText(c.text));
  const historyKnown = Array.isArray(changelog) && readable.changelog !== false;
  const history = Array.isArray(changelog) ? changelog : [];
  const commentsKnown = readable.comments !== false;

  // ---- Claim sources (what people typed) ------------------------------------------------
  const claimSources = [
    { label: 'Jira Summary', text: summary },
    { label: 'Jira Description', text: descriptionText },
    { label: 'Jira Comments', text: humanComments.map((c) => c.text).join(' \n ') },
    { label: 'Jira Labels', text: (labels || []).join(' ') }
  ].filter((s) => s.text && s.text.trim().length > 0);

  // ---- Documentation sources (Confluence pages that reference this issue) -------------
  const docSources = (confluencePages || [])
    .filter((p) => p.mentionsIssue && !isAppGeneratedText(p.title))
    .map((p) => ({
      label: `Confluence: ${p.title || p.id}${p.version ? ` (v${p.version})` : ''}`,
      text: `${p.title || ''} ${p.excerpt || ''}`,
      pageId: p.id,
      version: p.version || null
    }));
  const sopSources = (confluencePages || [])
    .filter((p) => !p.mentionsIssue && !isAppGeneratedText(p.title))
    .map((p) => ({ label: `SOP: ${p.title || p.id}${p.version ? ` (v${p.version})` : ''}`, text: `${p.title || ''} ${p.excerpt || ''}`, pageId: p.id, version: p.version || null }));

  // ---- Change-management evidence (system records only) -------------------------------
  const isDone = statusCategory === 'done';
  const approvalsAll = historyKnown || commentsKnown ? extractApprovals({ comments: commentsKnown ? commentList : [], changelog: history }) : [];
  const independent = approvalsAll.filter((a) => a.authorId !== assigneeId && a.authorId !== reporterId);
  const selfApprovals = approvalsAll.filter((a) => a.authorId === assigneeId || a.authorId === reporterId);
  const doneAt = historyKnown ? findCompletionTime({ changelog: history, statusCategoryById, currentStatusName: statusName, currentCategory: statusCategory }) : null;
  const lastMaterial = historyKnown ? findLastMaterialChange(history) : null;
  const firstIndependent = independent.length ? independent[0] : null;
  const lastIndependent = independent.length ? independent[independent.length - 1] : null;
  const releasedVersion = (fixVersions || []).find((v) => v && v.released && v.releaseDate);

  const changeControls = [];

  // CHG-1 Independent approval
  {
    let status;
    let recommendation;
    if (!historyKnown && !commentsKnown) {
      status = 'UNKNOWN';
      recommendation = 'Cannot read comments or history with your permissions, so approval cannot be verified.';
    } else if (independent.length > 0) {
      status = 'VERIFIED';
      recommendation = `Approved by ${firstIndependent.authorName} (${firstIndependent.ref}, ${iso(firstIndependent.at)}), who is neither the assignee nor the reporter.`;
    } else if (selfApprovals.length > 0) {
      status = 'FAIL';
      recommendation = `Only self-approval found (${selfApprovals[0].authorName}). Segregation of duties requires an approver who is not the assignee or reporter.`;
    } else {
      status = isDone ? 'FAIL' : 'MISSING';
      recommendation = isDone
        ? 'Issue was completed with no recorded approval.'
        : 'No approval recorded yet. An independent reviewer should comment "Approved" or move the issue to an approval status.';
    }
    changeControls.push({
      id: 'CHG-1',
      title: `Independent approval (${framework.changeControlRef})`,
      kind: 'evidence',
      weight: CHANGE_WEIGHTS.approval,
      status,
      earnedPoints: status === 'VERIFIED' ? CHANGE_WEIGHTS.approval : 0,
      recommendation,
      evidence: independent.map((a) => ({ who: a.authorName, when: iso(a.at), what: a.ref }))
    });
  }

  // CHG-2 Approval recorded before completion and before the release date
  {
    let status;
    let recommendation;
    if (!historyKnown) {
      status = 'UNKNOWN';
      recommendation = 'Issue history is not readable, so the order of approval and completion cannot be checked.';
    } else if (!firstIndependent) {
      status = isDone ? 'FAIL' : 'PENDING';
      recommendation = isDone ? 'Completed without an independent approval.' : 'Waiting for an independent approval.';
    } else if (!isDone) {
      status = 'PENDING';
      recommendation = 'Approved; issue is not completed yet.';
    } else if (doneAt === null) {
      status = 'UNKNOWN';
      recommendation = 'Issue is Done but no transition to Done appears in its history (created directly in Done?).';
    } else if (firstIndependent.at > doneAt) {
      status = 'FAIL';
      recommendation = `Approval (${iso(firstIndependent.at)}) came after the issue was completed (${iso(doneAt)}). Retroactive approvals do not satisfy change control.`;
    } else if (releasedVersion && iso(firstIndependent.at).slice(0, 10) > releasedVersion.releaseDate) {
      status = 'FAIL';
      recommendation = `Approval (${iso(firstIndependent.at).slice(0, 10)}) is later than release ${releasedVersion.name} (${releasedVersion.releaseDate}).`;
    } else {
      status = 'VERIFIED';
      recommendation = `Approved ${iso(firstIndependent.at)}, before completion at ${iso(doneAt)}${releasedVersion ? ` and release ${releasedVersion.name}` : ''}.`;
    }
    changeControls.push({
      id: 'CHG-2',
      title: 'Approval recorded before completion',
      kind: 'evidence',
      weight: CHANGE_WEIGHTS.timing,
      status,
      earnedPoints: status === 'VERIFIED' ? CHANGE_WEIGHTS.timing : 0,
      recommendation,
      evidence: doneAt ? [{ who: 'Jira history', when: iso(doneAt), what: 'entered a Done status' }] : []
    });
  }

  // CHG-3 Approval still matches the change (no material edit after the last approval)
  {
    let status;
    let recommendation;
    if (!historyKnown) {
      status = 'UNKNOWN';
      recommendation = 'Issue history is not readable, so edits after approval cannot be checked.';
    } else if (!lastIndependent) {
      status = 'PENDING';
      recommendation = 'Nothing approved yet.';
    } else if (lastMaterial && lastMaterial.at > lastIndependent.at) {
      status = 'STALE';
      recommendation = `"${lastMaterial.field}" was edited by ${lastMaterial.by} at ${iso(lastMaterial.at)}, after the last approval (${iso(lastIndependent.at)}). The approver signed off on a different change. Re-approval required.`;
    } else {
      status = 'VERIFIED';
      recommendation = 'No summary, description or fix-version edit after the last approval.';
    }
    changeControls.push({
      id: 'CHG-3',
      title: 'Approval still matches the change',
      kind: 'evidence',
      weight: CHANGE_WEIGHTS.integrity,
      status,
      earnedPoints: status === 'VERIFIED' ? CHANGE_WEIGHTS.integrity : 0,
      recommendation,
      evidence: lastMaterial ? [{ who: lastMaterial.by, when: iso(lastMaterial.at), what: `edited ${lastMaterial.field}` }] : []
    });
  }

  // ---- Documentation controls (claims vs Confluence documentation) ---------------------
  const validCustom = (customControls || []).filter(
    (c) => c && c.id && c.title && Array.isArray(c.keywords) && c.keywords.length > 0
  );
  const docControlDefs = [...framework.controls, ...validCustom.map((c) => ({ ...c, isCustom: true }))];
  const docControls = docControlDefs.map((ctrl) => {
    const documented = readable.confluence === false ? null : findKeyword(docSources, ctrl.keywords);
    const claimed = findKeyword(claimSources, ctrl.keywords);
    const mandated = findKeyword(sopSources, ctrl.keywords);
    let status;
    let recommendation;
    if (documented) {
      status = 'DOCUMENTED';
      recommendation = `Documented in ${documented.source}: "${documented.snippet}".`;
    } else if (readable.confluence === false) {
      status = 'UNKNOWN';
      recommendation = 'Confluence is not readable with your permissions.';
    } else if (claimed) {
      status = 'CLAIMED';
      recommendation = `Only claimed in ${claimed.source} ("${claimed.keyword}"). A claim is not evidence: link a Confluence page that references ${issueKey} and documents it.`;
    } else {
      status = 'MISSING';
      recommendation = `No documentation for ${ctrl.title}.`;
    }
    if (mandated && status !== 'DOCUMENTED') {
      recommendation += ` Required by ${mandated.source}.`;
    }
    return {
      id: ctrl.id,
      title: ctrl.title,
      kind: 'documentation',
      weight: DOC_WEIGHT,
      status,
      earnedPoints: status === 'DOCUMENTED' ? DOC_WEIGHT : 0,
      isCustom: Boolean(ctrl.isCustom),
      mandatedBy: mandated ? mandated.source : null,
      claim: claimed ? { source: claimed.source, keyword: claimed.keyword } : null,
      recommendation,
      citations: documented ? [{ source: documented.source, keyword: documented.keyword, snippet: documented.snippet }] : []
    };
  });

  const controls = [...changeControls, ...docControls];

  // ---- Risk statements ----------------------------------------------------------------
  const riskFlags = detectRiskFlags(claimSources);
  const totalPenalty = riskFlags.reduce((acc, f) => acc + f.penalty, 0);
  const hasCriticalRisk = riskFlags.some((f) => f.severity === 'CRITICAL');

  // ---- Score and verdict ----------------------------------------------------------------
  const maxPoints = controls.reduce((acc, c) => acc + c.weight, 0) || 100;
  const earned = controls.reduce((acc, c) => acc + c.earnedPoints, 0);
  const score = Math.max(0, Math.min(100, Math.round((earned / maxPoints) * 100) - totalPenalty));

  const byId = Object.fromEntries(changeControls.map((c) => [c.id, c.status]));
  let verdict;
  let verdictReason;
  if (hasCriticalRisk) {
    verdict = 'BLOCKED_CRITICAL_RISK';
    verdictReason = `Ticket text states a critical risk: ${riskFlags.filter((f) => f.severity === 'CRITICAL').map((f) => f.title).join('; ')}.`;
  } else if (byId['CHG-1'] === 'FAIL' || byId['CHG-2'] === 'FAIL') {
    verdict = 'BLOCKED_MISSING_EVIDENCE';
    verdictReason = changeControls.find((c) => c.status === 'FAIL').recommendation;
  } else if (Object.values(byId).includes('UNKNOWN')) {
    verdict = 'UNKNOWN';
    verdictReason = 'Some evidence could not be read, so ComplianceGate will not call this ready.';
  } else if (byId['CHG-3'] === 'STALE') {
    verdict = 'STALE_APPROVAL';
    verdictReason = changeControls.find((c) => c.id === 'CHG-3').recommendation;
  } else if (byId['CHG-1'] !== 'VERIFIED' || byId['CHG-2'] !== 'VERIFIED') {
    verdict = 'NEEDS_EVIDENCE';
    verdictReason = byId['CHG-1'] !== 'VERIFIED'
      ? changeControls[0].recommendation
      : changeControls[1].recommendation;
  } else {
    verdict = 'READY_TO_SHIP';
    verdictReason = 'Independent approval before completion, and nothing changed after approval.';
  }

  const gaps = [
    ...riskFlags.map((f) => `[${f.severity} ${f.id}] ${f.title}: ${f.remediation}`),
    ...controls
      .filter((c) => !['VERIFIED', 'DOCUMENTED'].includes(c.status))
      .map((c) => `[${c.id} ${c.status}] ${c.title}: ${c.recommendation}`)
  ];

  // ---- Change timeline: every event the verdict is based on, in time order -------------
  // This is what an auditor would otherwise reconstruct by hand from the History tab.
  const timeline = [];
  for (const h of history) {
    const at = toTime(h.created);
    if (at === null) continue;
    const who = h.authorName || h.authorId || 'Unknown user';
    for (const item of h.items || []) {
      const field = String(item.field || item.fieldId || '').toLowerCase();
      if (field === 'status') {
        const toCategory = statusCategoryById && item.to ? statusCategoryById[String(item.to)] : null;
        const toDone = toCategory === 'done' || (!toCategory && statusCategory === 'done' && item.toString === statusName);
        timeline.push({ at, who, kind: toDone ? 'done' : 'status', label: `moved to ${item.toString}` });
      } else if (MATERIAL_FIELDS.has(field)) {
        const afterApproval = lastIndependent && at > lastIndependent.at;
        timeline.push({
          at,
          who,
          kind: afterApproval ? 'stale-edit' : 'edit',
          label: `edited ${item.field || item.fieldId}${afterApproval ? ' after the approval' : ''}`
        });
      }
    }
  }
  for (const a of approvalsAll) {
    const isIndependent = a.authorId !== assigneeId && a.authorId !== reporterId;
    const late = isIndependent && doneAt !== null && a.at > doneAt;
    timeline.push({
      at: a.at,
      who: a.authorName,
      kind: !isIndependent ? 'self-approval' : late ? 'late-approval' : 'approval',
      label: !isIndependent
        ? `approved their own change (${a.ref}), not counted`
        : late
          ? `approved after the issue was done (${a.ref})`
          : `approved (${a.ref}), independent`
    });
  }
  timeline.sort((x, y) => x.at - y.at);
  const timelineOut = timeline.slice(-30).map((e) => ({ ...e, at: iso(e.at) }));

  const evidenceRecord = {
    issueKey,
    assigneeId,
    reporterId,
    approvals: independent.map((a) => ({ by: a.authorId, at: iso(a.at), ref: a.ref })),
    doneAt: iso(doneAt),
    lastMaterialChange: lastMaterial ? iso(lastMaterial.at) : null,
    pages: docSources.map((d) => ({ id: d.pageId, version: d.version }))
  };

  return {
    issueKey,
    summary,
    framework: framework.id,
    frameworkName: framework.name,
    industry: framework.industry,
    engineVersion: '3.0',
    score,
    verdict,
    verdictReason,
    assigneeName,
    statusName,
    statusCategory,
    // Compact evidence used by the auditor sample pack.
    approval: firstIndependent ? { by: firstIndependent.authorName, at: iso(firstIndependent.at), ref: firstIndependent.ref } : null,
    completedAt: iso(doneAt),
    timeline: timelineOut,
    claimsFound: docControls.filter((c) => c.status === 'CLAIMED').length,
    confluenceDocsLinked: docSources.length,
    confluenceTitles: (confluencePages || []).map((p) => p.title),
    riskFlags,
    controls,
    gaps,
    evidenceFingerprint: fingerprint(evidenceRecord),
    evaluatedAt: new Date().toISOString()
  };
}

// ---------------------------------------------------------------------------------------
// Release aggregation
// ---------------------------------------------------------------------------------------

export function evaluateProjectRelease(projectKey, issueAudits, frameworkId = 'SOC2', scope = {}) {
  const framework = FRAMEWORKS[frameworkId] || FRAMEWORKS.SOC2;
  const total = issueAudits.length;
  const counts = {
    READY_TO_SHIP: 0,
    NEEDS_EVIDENCE: 0,
    STALE_APPROVAL: 0,
    UNKNOWN: 0,
    BLOCKED_MISSING_EVIDENCE: 0,
    BLOCKED_CRITICAL_RISK: 0
  };

  let scoreSum = 0;
  const missingByControl = {};

  for (const a of issueAudits) {
    scoreSum += a.score;
    counts[a.verdict] = (counts[a.verdict] || 0) + 1;
    for (const c of a.controls) {
      if (c.kind === 'evidence' && !['VERIFIED', 'PENDING'].includes(c.status)) {
        const key = `${c.id} — ${c.title}`;
        missingByControl[key] = (missingByControl[key] || 0) + 1;
      }
    }
  }

  const averageScore = total > 0 ? Math.round(scoreSum / total) : 0;
  let releaseVerdict;
  if (total === 0) releaseVerdict = 'NO_ISSUES';
  else if (counts.BLOCKED_CRITICAL_RISK || counts.BLOCKED_MISSING_EVIDENCE || counts.STALE_APPROVAL) releaseVerdict = 'NO_GO';
  else if (counts.UNKNOWN) releaseVerdict = 'UNVERIFIED';
  else if (counts.NEEDS_EVIDENCE) releaseVerdict = 'CONDITIONAL_GO';
  else releaseVerdict = 'GO_TO_SHIP';

  const topGaps = Object.entries(missingByControl)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([control, count]) => ({ control, affectedIssues: count }));

  const issues = issueAudits.map((a) => ({
    issueKey: a.issueKey,
    summary: a.summary,
    score: a.score,
    verdict: a.verdict,
    verdictReason: a.verdictReason,
    riskCount: a.riskFlags.length,
    gapCount: a.controls.filter((c) => !['VERIFIED', 'DOCUMENTED', 'PENDING'].includes(c.status)).length,
    claimsFound: a.claimsFound,
    confluenceDocsLinked: a.confluenceDocsLinked,
    evidenceFingerprint: a.evidenceFingerprint
  }));

  return {
    projectKey,
    fixVersion: scope.fixVersion || null,
    framework: framework.id,
    frameworkName: framework.name,
    totalIssues: total,
    coverage: {
      audited: total,
      matched: typeof scope.matched === 'number' ? scope.matched : total,
      truncated: Boolean(scope.truncated)
    },
    averageScore,
    releaseVerdict,
    counts,
    topGaps,
    issues,
    releaseFingerprint: fingerprint(issues.map((i) => ({ k: i.issueKey, v: i.verdict, f: i.evidenceFingerprint }))),
    evaluatedAt: new Date().toISOString()
  };
}

// ---------------------------------------------------------------------------------------
// Auditor sample pack
//
// An external auditor testing change management asks for (1) the population: every change
// in scope, and (2) evidence for a sample of it. The sample must be reproducible, so nobody
// can be accused of picking the clean tickets. ComplianceGate ranks each issue by
// SHA-256("<seed>:<issueKey>") and takes the lowest n. Anyone with the seed and the
// population list can recompute the same sample with a spreadsheet or one line of code.
// ---------------------------------------------------------------------------------------

export const SAMPLE_METHOD = 'Rank each issue key in the population by SHA-256("<seed>:<issueKey>") in hex, ascending; take the first n.';

function sha256Hex(text) {
  return createHash('sha256').update(text).digest('hex');
}

/**
 * Draws a reproducible audit sample from per-issue audit results.
 *
 * @param {Array} audits            results of evaluateCompliance()
 * @param {object} options
 * @param {string} options.seed     required; the same seed always gives the same sample
 * @param {number} [options.sampleSize=25]
 * @param {boolean} [options.completedOnly=true] population = changes that reached Done
 * @param {string} [options.scope]  human label, e.g. "PAY fix version 2.4"
 */
export function buildAuditSample(audits, { seed, sampleSize = 25, completedOnly = true, scope = '' } = {}) {
  const cleanSeed = String(seed ?? '').trim();
  if (!cleanSeed) {
    throw new Error('A sample seed is required so the sample can be reproduced.');
  }
  const requested = Math.max(1, Math.min(200, Math.floor(Number(sampleSize)) || 25));

  // Population: sorted by issue key so its fingerprint does not depend on API order.
  const population = (audits || [])
    .filter((a) => !completedOnly || a.statusCategory === 'done')
    .sort((a, b) => a.issueKey.localeCompare(b.issueKey, 'en', { numeric: true }));

  const ranked = population
    .map((a) => ({ audit: a, rank: sha256Hex(`${cleanSeed}:${a.issueKey}`) }))
    .sort((x, y) => (x.rank < y.rank ? -1 : x.rank > y.rank ? 1 : 0));

  const items = ranked.slice(0, Math.min(requested, ranked.length)).map(({ audit, rank }) => ({
    issueKey: audit.issueKey,
    summary: audit.summary,
    rank: rank.slice(0, 16),
    statusName: audit.statusName || '',
    assigneeName: audit.assigneeName || null,
    approval: audit.approval || null,
    completedAt: audit.completedAt || null,
    verdict: audit.verdict,
    verdictReason: audit.verdictReason,
    exception: audit.verdict !== 'READY_TO_SHIP',
    evidenceFingerprint: audit.evidenceFingerprint
  }));

  const exceptions = items.filter((i) => i.exception).length;
  let conclusion;
  if (population.length === 0) {
    conclusion = completedOnly
      ? 'Empty population: no issue in scope has reached a Done status yet.'
      : 'Empty population: no issues in scope.';
  } else if (exceptions === 0) {
    conclusion = `No exceptions: all ${items.length} sampled change(s) have independent approval recorded before completion and no edits after approval.`;
  } else {
    conclusion = `${exceptions} exception(s) in ${items.length} sampled change(s). Each exception lists its reason below.`;
  }

  return {
    scope,
    seed: cleanSeed,
    method: SAMPLE_METHOD,
    completedOnly: Boolean(completedOnly),
    populationSize: population.length,
    requestedSampleSize: requested,
    sampleSize: items.length,
    populationFingerprint: fingerprint(population.map((a) => a.issueKey)),
    population: population.map((a) => ({
      issueKey: a.issueKey,
      summary: a.summary,
      statusName: a.statusName || '',
      completedAt: a.completedAt || null,
      verdict: a.verdict
    })),
    items,
    exceptions,
    conclusion,
    generatedAt: new Date().toISOString()
  };
}

export function buildSamplePackHtml(sample) {
  const itemRows = sample.items
    .map(
      (i) =>
        `<tr><td><strong>${escapeXml(i.issueKey)}</strong></td><td><code>${escapeXml(i.rank)}</code></td><td>${escapeXml(i.summary)}</td><td>${escapeXml(i.approval ? `${i.approval.by} @ ${i.approval.at} (${i.approval.ref})` : 'none')}</td><td>${escapeXml(i.completedAt || 'not completed')}</td><td>${i.exception ? '<strong>EXCEPTION</strong>' : 'OK'} &mdash; ${escapeXml(i.verdict)}</td><td>${escapeXml(i.verdictReason)}</td><td><code>${escapeXml(String(i.evidenceFingerprint).slice(0, 16))}</code></td></tr>`
    )
    .join('');
  const popRows = sample.population
    .map(
      (p) =>
        `<tr><td>${escapeXml(p.issueKey)}</td><td>${escapeXml(p.summary)}</td><td>${escapeXml(p.statusName)}</td><td>${escapeXml(p.completedAt || '')}</td><td>${escapeXml(p.verdict)}</td></tr>`
    )
    .join('');

  return `
<h2>ComplianceGate Audit Sample Pack &mdash; ${escapeXml(sample.scope)}</h2>
<p><strong>Conclusion:</strong> ${escapeXml(sample.conclusion)}<br/>
<strong>Population:</strong> ${sample.populationSize} change(s)${sample.completedOnly ? ' that reached a Done status' : ''}; population fingerprint (SHA-256 of the sorted key list) <code>${escapeXml(sample.populationFingerprint)}</code><br/>
<strong>Sample:</strong> ${sample.sampleSize} of ${sample.populationSize} (requested ${sample.requestedSampleSize})<br/>
<strong>Seed:</strong> <code>${escapeXml(sample.seed)}</code><br/>
<strong>Selection method:</strong> ${escapeXml(sample.method)}<br/>
<strong>Generated at:</strong> ${escapeXml(sample.generatedAt)}</p>
<p>To re-perform the selection: take the population list below, compute SHA-256 of <code>${escapeXml(sample.seed)}:&lt;issue key&gt;</code> for each key, sort ascending and take the first ${sample.sampleSize}. Evidence comes from Jira records (comment authors and timestamps, status history); text typed into tickets is not used as evidence.</p>
<h3>Sampled changes and evidence</h3>
<table>
  <thead><tr><th>Issue</th><th>Rank</th><th>Summary</th><th>Independent approval</th><th>Completed</th><th>Result</th><th>Reason</th><th>Evidence fingerprint</th></tr></thead>
  <tbody>${itemRows}</tbody>
</table>
<h3>Population</h3>
<table>
  <thead><tr><th>Issue</th><th>Summary</th><th>Status</th><th>Completed</th><th>Verdict</th></tr></thead>
  <tbody>${popRows}</tbody>
</table>
`.trim();
}

// ---------------------------------------------------------------------------------------
// Output builders (Confluence storage XHTML and Jira ADF). All start with APP_MARKER text.
// ---------------------------------------------------------------------------------------

function controlRowsHtml(controls) {
  return controls
    .map(
      (c) =>
        `<tr><td><strong>${escapeXml(c.id)}</strong></td><td>${escapeXml(c.title)}</td><td>${escapeXml(c.kind)}</td><td>${escapeXml(c.status)}</td><td>${c.earnedPoints}/${c.weight}</td><td>${escapeXml(c.recommendation)}</td></tr>`
    )
    .join('');
}

export function buildConfluenceAuditHtml(auditResult) {
  const riskSection =
    auditResult.riskFlags && auditResult.riskFlags.length > 0
      ? `<h3>Risk statements found in ticket text</h3><ul>${auditResult.riskFlags
          .map(
            (f) =>
              `<li><strong>[${escapeXml(f.severity)}] ${escapeXml(f.title)}</strong> (${escapeXml(f.source)}): <em>&quot;${escapeXml(f.snippet)}&quot;</em> &rarr; ${escapeXml(f.remediation)}</li>`
          )
          .join('')}</ul>`
      : '<p><strong>Risk statements:</strong> none found.</p>';

  return `
<h2>ComplianceGate Audit Report: ${escapeXml(auditResult.issueKey)}</h2>
<p><strong>Summary:</strong> ${escapeXml(auditResult.summary || 'N/A')}<br/>
<strong>Framework:</strong> ${escapeXml(auditResult.frameworkName)}<br/>
<strong>Verdict:</strong> ${escapeXml(auditResult.verdict)} &mdash; ${escapeXml(auditResult.verdictReason)}<br/>
<strong>Evidence score:</strong> ${auditResult.score}/100<br/>
<strong>Evidence fingerprint (SHA-256):</strong> <code>${escapeXml(auditResult.evidenceFingerprint)}</code><br/>
<strong>Engine:</strong> ComplianceGate ${escapeXml(auditResult.engineVersion)} (claims in ticket text never count as evidence)<br/>
<strong>Evaluated at:</strong> ${escapeXml(auditResult.evaluatedAt)}</p>
${riskSection}
<h3>Control verification</h3>
<table>
  <thead>
    <tr><th>Control</th><th>Requirement</th><th>Type</th><th>Status</th><th>Points</th><th>Evidence / remediation</th></tr>
  </thead>
  <tbody>${controlRowsHtml(auditResult.controls)}</tbody>
</table>
`.trim();
}

export function buildProjectReleaseDossierHtml(releaseSummary) {
  const rows = releaseSummary.issues
    .map(
      (i) =>
        `<tr><td><strong>${escapeXml(i.issueKey)}</strong></td><td>${escapeXml(i.summary)}</td><td>${escapeXml(i.verdict)}</td><td>${escapeXml(i.verdictReason)}</td><td>${i.score}/100</td><td><code>${escapeXml(String(i.evidenceFingerprint).slice(0, 16))}</code></td></tr>`
    )
    .join('');

  const topGapsHtml =
    releaseSummary.topGaps.length > 0
      ? `<ul>${releaseSummary.topGaps.map((g) => `<li>${escapeXml(g.control)} (${g.affectedIssues} issue(s))</li>`).join('')}</ul>`
      : '<p>No recurring evidence gaps.</p>';

  const scopeText = releaseSummary.fixVersion ? `fix version ${escapeXml(releaseSummary.fixVersion)}` : 'recent issues';
  const cov = releaseSummary.coverage || { audited: releaseSummary.totalIssues, matched: releaseSummary.totalIssues };

  return `
<h2>ComplianceGate Release Dossier — Project ${escapeXml(releaseSummary.projectKey)}</h2>
<p><strong>Scope:</strong> ${scopeText} &mdash; audited ${cov.audited} of ${cov.matched} matching issue(s)${cov.truncated ? ' (TRUNCATED: release is larger than the scan limit)' : ''}<br/>
<strong>Framework:</strong> ${escapeXml(releaseSummary.frameworkName)}<br/>
<strong>Release decision:</strong> ${escapeXml(releaseSummary.releaseVerdict)}<br/>
<strong>Average evidence score:</strong> ${releaseSummary.averageScore}/100<br/>
<strong>Release fingerprint (SHA-256):</strong> <code>${escapeXml(releaseSummary.releaseFingerprint)}</code><br/>
<strong>Generated at:</strong> ${escapeXml(releaseSummary.evaluatedAt)}</p>
<h3>Recurring evidence gaps</h3>
${topGapsHtml}
<h3>Per-issue evidence</h3>
<table>
  <thead>
    <tr><th>Issue</th><th>Summary</th><th>Verdict</th><th>Reason</th><th>Score</th><th>Fingerprint</th></tr>
  </thead>
  <tbody>${rows}</tbody>
</table>
`.trim();
}

export function buildRemediationCommentAdf(auditResult) {
  const items = [];

  for (const f of auditResult.riskFlags || []) {
    items.push({
      type: 'listItem',
      content: [
        {
          type: 'paragraph',
          content: [
            { type: 'text', text: `[${f.severity}] ${f.title}: `, marks: [{ type: 'strong' }] },
            { type: 'text', text: f.remediation }
          ]
        }
      ]
    });
  }

  for (const c of auditResult.controls || []) {
    if (!['VERIFIED', 'DOCUMENTED', 'PENDING'].includes(c.status)) {
      items.push({
        type: 'listItem',
        content: [
          {
            type: 'paragraph',
            content: [
              { type: 'text', text: `[${c.id} - ${c.status}] ${c.title}: `, marks: [{ type: 'strong' }] },
              { type: 'text', text: c.recommendation }
            ]
          }
        ]
      });
    }
  }

  const content = [
    {
      type: 'heading',
      attrs: { level: 3 },
      content: [
        {
          // This heading is the APP_MARKER that keeps the comment out of future audits.
          type: 'text',
          text: `ComplianceGate Remediation Checklist (${auditResult.framework} — ${auditResult.verdict.replaceAll('_', ' ')})`
        }
      ]
    },
    {
      type: 'paragraph',
      content: [{ type: 'text', text: auditResult.verdictReason || '' }]
    }
  ];

  if (items.length > 0) {
    content.push({ type: 'bulletList', content: items });
  } else {
    content.push({
      type: 'paragraph',
      content: [{ type: 'text', text: 'All change-management evidence verified. No remediation items pending.' }]
    });
  }

  return { type: 'doc', version: 1, content };
}
