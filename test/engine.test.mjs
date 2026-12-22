// ComplianceGate engine v3 tests.
// The "adversarial" block reproduces the v2 failures found on 22 Dec 2026 (keyword claims,
// the app's own checklist raising the score, negation tricks) and asserts they no longer pass.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertValidIssueKey,
  assertValidProjectKey,
  escapeXml,
  extractPlainTextFromAdf,
  evaluateCompliance,
  evaluateProjectRelease,
  buildConfluenceAuditHtml,
  buildProjectReleaseDossierHtml,
  buildRemediationCommentAdf,
  fingerprint,
  buildAuditSample,
  buildSamplePackHtml,
  detectRiskFlags
} from '../src/compliance/engine.js';
import { createHash } from 'node:crypto';

// --- Fixture helpers -------------------------------------------------------------------
const DEV = 'acc-dev';      // assignee + reporter (the person making the change)
const REVIEWER = 'acc-rev'; // independent approver
const STATUS_CAT = { 1: 'new', 3: 'indeterminate', 10001: 'done' };

const t = (h) => `2026-12-20T${String(h).padStart(2, '0')}:00:00.000Z`;
const comment = (id, authorId, text, hour, authorType = 'atlassian') => ({
  id, authorId, authorName: authorId === REVIEWER ? 'Rina Reviewer' : 'Dana Dev', authorType, created: t(hour), text
});
const move = (authorId, hour, to, toString) => ({
  authorId, authorName: authorId, authorType: 'atlassian', created: t(hour), items: [{ field: 'status', to: String(to), toString }]
});
const edit = (authorId, hour, field) => ({
  authorId, authorName: authorId, authorType: 'atlassian', created: t(hour), items: [{ field, toString: 'changed' }]
});

function issue(overrides = {}) {
  return {
    issueKey: 'PAY-1',
    summary: 'Rotate payment gateway credentials',
    descriptionText: 'Rotate keys for the gateway.',
    comments: [],
    labels: [],
    assigneeId: DEV,
    reporterId: DEV,
    statusName: 'Done',
    statusCategory: 'done',
    changelog: [move(DEV, 9, 3, 'In Progress'), move(DEV, 12, 10001, 'Done')],
    statusCategoryById: STATUS_CAT,
    frameworkId: 'SOC2',
    ...overrides
  };
}

// --- Input safety ------------------------------------------------------------------------
test('issue and project keys reject injection attempts', () => {
  assert.equal(assertValidIssueKey('CD-12'), 'CD-12');
  assert.equal(assertValidProjectKey('FIN_OPS'), 'FIN_OPS');
  assert.throws(() => assertValidIssueKey('CD-1" OR project != "X'), /Invalid Jira issue key/);
  assert.throws(() => assertValidProjectKey('CD; DROP TABLE'), /Invalid Jira project key/);
});

test('ADF extraction skips quoted blocks so a quoted "Approved" is not an approval', () => {
  const adf = {
    type: 'doc',
    content: [
      { type: 'blockquote', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Approved' }] }] },
      { type: 'paragraph', content: [{ type: 'text', text: 'Quoting the old thread.' }] }
    ]
  };
  const text = extractPlainTextFromAdf(adf);
  assert.doesNotMatch(text, /Approved/);
  assert.match(text, /Quoting the old thread/);
});

// --- Adversarial: v2 false READY cases -------------------------------------------------
test('ADV-1 keyword-only claims never produce READY (v2 gave 100 READY_TO_SHIP)', () => {
  const r = evaluateCompliance(issue({
    statusCategory: 'indeterminate', statusName: 'In Progress', changelog: [move(DEV, 9, 3, 'In Progress')],
    summary: 'RBAC OAuth encryption TLS audit log SIEM peer review approval rollback staging'
  }));
  assert.notEqual(r.verdict, 'READY_TO_SHIP');
  assert.ok(r.score < 50, `score ${r.score} should stay low`);
  assert.ok(r.controls.filter((c) => c.kind === 'documentation').every((c) => c.status === 'CLAIMED'));
});

test('ADV-2 the app\'s own remediation checklist does not change the next audit (v2 jumped 0 -> 100)', () => {
  const base = issue({ statusCategory: 'indeterminate', statusName: 'In Progress', changelog: [move(DEV, 9, 3, 'In Progress')] });
  const first = evaluateCompliance(base);
  const checklistText = extractPlainTextFromAdf(buildRemediationCommentAdf(first));
  // Posted under the user's identity (asUser), so only the marker identifies it.
  const second = evaluateCompliance({ ...base, comments: [comment('c9', DEV, checklistText, 10)] });
  assert.equal(second.score, first.score);
  assert.equal(second.verdict, first.verdict);
  assert.equal(second.riskFlags.length, 0, 'checklist titles like "Bypassed Peer Review" must not be read as risk statements');
});

test('ADV-3 negation anywhere in the clause is not credit ("did not have time for any encryption")', () => {
  const r = evaluateCompliance(issue({
    descriptionText: 'We did not have time this sprint for any encryption, rbac, oauth, audit log or rollback work.',
    confluencePages: [{ id: '7', title: 'PAY-1 design', excerpt: 'PAY-1: we did not have time for encryption or audit log.', mentionsIssue: true, version: 2 }]
  }));
  assert.notEqual(r.verdict, 'READY_TO_SHIP');
  const enc = r.controls.find((c) => c.id === 'A1.2');
  assert.notEqual(enc.status, 'DOCUMENTED');
});

test('ADV-4 labels alone cannot pass documentation controls', () => {
  const r = evaluateCompliance(issue({ labels: ['rbac', 'mfa', 'siem', 'encryption', 'tls', 'rollback'] }));
  assert.ok(r.controls.filter((c) => c.kind === 'documentation').every((c) => c.status !== 'DOCUMENTED'));
});

test('ADV-5 a comment that only asks for approval is not an approval', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Can you approve this before Friday?', 10)] }));
  assert.equal(r.controls.find((c) => c.id === 'CHG-1').status, 'FAIL');
});

test('ADV-6 comments from apps are never approvals', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', 'acc-bot', 'Approved', 10, 'app')] }));
  assert.notEqual(r.verdict, 'READY_TO_SHIP');
});

// --- Segregation of duties and timing --------------------------------------------------
test('SOD-1 self-approval by the assignee is blocked', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', DEV, 'Approved', 10)] }));
  assert.equal(r.verdict, 'BLOCKED_MISSING_EVIDENCE');
  assert.equal(r.controls.find((c) => c.id === 'CHG-1').status, 'FAIL');
  assert.match(r.verdictReason, /self-approval/i);
});

test('SOD-2 independent approval before completion is READY', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 10)] }));
  assert.equal(r.verdict, 'READY_TO_SHIP');
  assert.equal(r.controls.find((c) => c.id === 'CHG-1').status, 'VERIFIED');
  assert.equal(r.controls.find((c) => c.id === 'CHG-2').status, 'VERIFIED');
  assert.equal(r.controls.find((c) => c.id === 'CHG-3').status, 'VERIFIED');
});

test('SOD-3 approval recorded after the issue was already Done is blocked (retroactive)', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 14)] }));
  assert.equal(r.verdict, 'BLOCKED_MISSING_EVIDENCE');
  assert.match(r.verdictReason, /after the issue was completed/);
});

test('SOD-4 completed with no approval at all is blocked', () => {
  const r = evaluateCompliance(issue());
  assert.equal(r.verdict, 'BLOCKED_MISSING_EVIDENCE');
});

test('SOD-5 approval later than the fix version release date is blocked', () => {
  const r = evaluateCompliance(issue({
    comments: [comment('c1', REVIEWER, 'Approved', 10)],
    fixVersions: [{ name: '2.4', released: true, releaseDate: '2026-12-19' }]
  }));
  assert.equal(r.verdict, 'BLOCKED_MISSING_EVIDENCE');
  assert.match(r.verdictReason, /later than release 2.4/);
});

test('SOD-6 an approver who later comments "Revoked" no longer counts', () => {
  const r = evaluateCompliance(issue({
    comments: [comment('c1', REVIEWER, 'Approved', 10), comment('c2', REVIEWER, 'Revoked, wrong environment', 11)]
  }));
  assert.equal(r.verdict, 'BLOCKED_MISSING_EVIDENCE');
});

test('SOD-7 an approval status transition by an independent user counts', () => {
  const r = evaluateCompliance(issue({
    changelog: [move(DEV, 9, 3, 'In Progress'), move(REVIEWER, 10, 4, 'Approved'), move(DEV, 12, 10001, 'Done')]
  }));
  assert.equal(r.verdict, 'READY_TO_SHIP');
});

// --- Stale approvals -------------------------------------------------------------------
test('STALE-1 editing the description after approval makes the approval stale', () => {
  const r = evaluateCompliance(issue({
    statusCategory: 'indeterminate', statusName: 'In Progress',
    changelog: [move(DEV, 9, 3, 'In Progress'), edit(DEV, 11, 'description')],
    comments: [comment('c1', REVIEWER, 'Approved', 10)]
  }));
  assert.equal(r.verdict, 'STALE_APPROVAL');
});

test('STALE-2 re-approval after the edit restores the approval', () => {
  const r = evaluateCompliance(issue({
    changelog: [move(DEV, 9, 3, 'In Progress'), edit(DEV, 11, 'description'), move(DEV, 13, 10001, 'Done')],
    comments: [comment('c1', REVIEWER, 'Approved', 10), comment('c2', REVIEWER, 'Approved again after the change', 12)]
  }));
  assert.equal(r.verdict, 'READY_TO_SHIP');
});

// --- Unknown evidence ------------------------------------------------------------------
test('UNK-1 unreadable history never produces READY', () => {
  const r = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 10)], changelog: undefined, readable: { changelog: false } }));
  assert.equal(r.verdict, 'UNKNOWN');
});

test('UNK-2 unreadable Confluence marks documentation UNKNOWN, not DOCUMENTED', () => {
  const r = evaluateCompliance(issue({ readable: { confluence: false }, summary: 'encryption' }));
  assert.ok(r.controls.filter((c) => c.kind === 'documentation').every((c) => c.status === 'UNKNOWN'));
});

// --- Documentation and critical risks --------------------------------------------------
test('DOC-1 a Confluence page that references the issue documents a control, with page version', () => {
  const r = evaluateCompliance(issue({
    comments: [comment('c1', REVIEWER, 'Approved', 10)],
    confluencePages: [{ id: '42', title: 'PAY-1 change record', excerpt: 'PAY-1 uses AES-256 encryption via KMS.', mentionsIssue: true, version: 3 }]
  }));
  const enc = r.controls.find((c) => c.id === 'A1.2');
  assert.equal(enc.status, 'DOCUMENTED');
  assert.match(enc.recommendation, /v3/);
});

test('RISK-1 stated critical risks block the issue even with an approval', () => {
  const r = evaluateCompliance(issue({
    descriptionText: 'Skipped peer review, disabled encryption and stored a plaintext password temporarily.',
    comments: [comment('c1', REVIEWER, 'Approved', 10)]
  }));
  assert.equal(r.verdict, 'BLOCKED_CRITICAL_RISK');
  assert.ok(r.riskFlags.length >= 3);
});

// --- Fingerprints and release aggregation ----------------------------------------------
test('FP-1 the evidence fingerprint is stable and changes when evidence changes', () => {
  const a = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 10)] }));
  const b = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 10)] }));
  const c = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 11)] }));
  assert.equal(a.evidenceFingerprint, b.evidenceFingerprint);
  assert.notEqual(a.evidenceFingerprint, c.evidenceFingerprint);
  assert.equal(fingerprint({ b: 1, a: 2 }), fingerprint({ a: 2, b: 1 }));
});

test('REL-1 release aggregation: any blocked or stale issue is NO_GO, coverage is reported', () => {
  const ready = evaluateCompliance(issue({ issueKey: 'PAY-1', comments: [comment('c1', REVIEWER, 'Approved', 10)] }));
  const blocked = evaluateCompliance(issue({ issueKey: 'PAY-2', comments: [comment('c1', DEV, 'Approved', 10)] }));
  const rel = evaluateProjectRelease('PAY', [ready, blocked], 'SOC2', { fixVersion: '2.4', matched: 60, truncated: false });
  assert.equal(rel.releaseVerdict, 'NO_GO');
  assert.equal(rel.counts.READY_TO_SHIP, 1);
  assert.equal(rel.counts.BLOCKED_MISSING_EVIDENCE, 1);
  assert.equal(rel.coverage.matched, 60);
  assert.equal(rel.fixVersion, '2.4');
  const onlyReady = evaluateProjectRelease('PAY', [ready], 'SOC2');
  assert.equal(onlyReady.releaseVerdict, 'GO_TO_SHIP');
});

test('OUT-1 Confluence and Jira outputs are escaped and carry the app marker', () => {
  const r = evaluateCompliance(issue({ summary: 'Fix <script>alert(1)</script> & "quotes"', comments: [comment('c1', REVIEWER, 'Approved', 10)] }));
  const html = buildConfluenceAuditHtml(r);
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;'));
  assert.match(html, /^<h2>ComplianceGate Audit Report/);
  const rel = evaluateProjectRelease('PAY', [r], 'SOC2', { fixVersion: '2.4', matched: 1 });
  assert.match(buildProjectReleaseDossierHtml(rel), /audited 1 of 1/);
  assert.equal(escapeXml(`<'&">`), '&lt;&#39;&amp;&quot;&gt;');
  const adf = buildRemediationCommentAdf(r);
  assert.match(adf.content[0].content[0].text, /^ComplianceGate Remediation Checklist/);
});

// --- Auditor sample pack ---------------------------------------------------------------
function population(n) {
  const out = [];
  for (let i = 1; i <= n; i += 1) {
    const approved = i % 3 !== 0; // every third change has no independent approval
    out.push(evaluateCompliance(issue({
      issueKey: `PAY-${i}`,
      comments: approved ? [comment(`c${i}`, REVIEWER, 'Approved', 10)] : []
    })));
  }
  // two open issues that must stay out of a completed-only population
  out.push(evaluateCompliance(issue({ issueKey: 'PAY-900', statusCategory: 'indeterminate', statusName: 'In Progress', changelog: [move(DEV, 9, 3, 'In Progress')] })));
  out.push(evaluateCompliance(issue({ issueKey: 'PAY-901', statusCategory: 'indeterminate', statusName: 'In Progress', changelog: [move(DEV, 9, 3, 'In Progress')] })));
  return out;
}

test('SAMPLE-1 same seed gives the same sample regardless of API order; the method can be re-performed independently', () => {
  const pop = population(60);
  const a = buildAuditSample(pop, { seed: 'Q4-2026-audit', sampleSize: 25 });
  const b = buildAuditSample([...pop].reverse(), { seed: 'Q4-2026-audit', sampleSize: 25 });
  assert.deepEqual(a.items.map((i) => i.issueKey), b.items.map((i) => i.issueKey));
  assert.equal(a.populationFingerprint, b.populationFingerprint);
  assert.equal(a.populationSize, 60, 'open issues are excluded from a completed-only population');
  assert.equal(a.sampleSize, 25);
  // Re-perform exactly as the Confluence page instructs.
  const expected = a.population
    .map((p) => ({ k: p.issueKey, h: createHash('sha256').update(`Q4-2026-audit:${p.issueKey}`).digest('hex') }))
    .sort((x, y) => (x.h < y.h ? -1 : 1))
    .slice(0, 25)
    .map((x) => x.k);
  assert.deepEqual(a.items.map((i) => i.issueKey), expected);
});

test('SAMPLE-2 a different seed draws a different sample; exceptions are counted with reasons', () => {
  const pop = population(60);
  const a = buildAuditSample(pop, { seed: 'seed-A', sampleSize: 10 });
  const b = buildAuditSample(pop, { seed: 'seed-B', sampleSize: 10 });
  assert.notDeepEqual(a.items.map((i) => i.issueKey), b.items.map((i) => i.issueKey));
  const expectedExceptions = a.items.filter((i) => i.verdict !== 'READY_TO_SHIP').length;
  assert.equal(a.exceptions, expectedExceptions);
  assert.ok(a.items.filter((i) => i.exception).every((i) => i.verdictReason.length > 0));
  const ok = a.items.find((i) => !i.exception);
  assert.ok(ok.approval && ok.approval.by === 'Rina Reviewer' && ok.completedAt, 'clean items carry approver and completion time');
});

test('SAMPLE-3 small populations, empty populations and missing seeds', () => {
  const pop = population(3);
  const s = buildAuditSample(pop, { seed: 'x', sampleSize: 25 });
  assert.equal(s.sampleSize, 3);
  assert.equal(s.requestedSampleSize, 25);
  const all = buildAuditSample(pop, { seed: 'x', completedOnly: false });
  assert.equal(all.populationSize, 5);
  const empty = buildAuditSample(pop.slice(3), { seed: 'x' });
  assert.equal(empty.populationSize, 0);
  assert.match(empty.conclusion, /Empty population/);
  assert.throws(() => buildAuditSample(pop, { seed: '  ' }), /seed is required/);
});

test('SAMPLE-4 sample pack page is escaped, states the method and is ignored as evidence', () => {
  const pop = population(3);
  pop[0].summary = '<img src=x onerror=alert(1)>';
  const html = buildSamplePackHtml(buildAuditSample(pop, { seed: 'a<b', scope: 'PAY 2.4' }));
  assert.ok(!html.includes('<img'));
  assert.match(html, /^<h2>ComplianceGate Audit Sample Pack/);
  assert.match(html, /SHA-256/);
  assert.match(html, /a&lt;b/);
});

// --- Change timeline -------------------------------------------------------------------
test('TL-1 timeline orders events and labels self-approval, late approval and edits after approval', () => {
  const self = evaluateCompliance(issue({ comments: [comment('c1', DEV, 'Approved', 10)] }));
  assert.deepEqual(self.timeline.map((e) => e.kind), ['status', 'self-approval', 'done']);
  const late = evaluateCompliance(issue({ comments: [comment('c1', REVIEWER, 'Approved', 14)] }));
  assert.equal(late.timeline[late.timeline.length - 1].kind, 'late-approval');
  const stale = evaluateCompliance(issue({
    statusCategory: 'indeterminate', statusName: 'In Progress',
    changelog: [move(DEV, 9, 3, 'In Progress'), edit(DEV, 11, 'description')],
    comments: [comment('c1', REVIEWER, 'Approved', 10)]
  }));
  assert.deepEqual(stale.timeline.map((e) => e.kind), ['status', 'approval', 'stale-edit']);
  assert.match(stale.timeline[2].label, /after the approval/);
});

test('RISK-2 disabling an old TLS/SSL version is hardening, disabling TLS itself is a risk', () => {
  const ids = (t) => detectRiskFlags([{ text: t, label: 'description' }]).map((f) => f.id);
  assert.deepEqual(ids('Disable TLS 1.0/1.1 on the payout gateway load balancer.'), []);
  assert.deepEqual(ids('Remove SSLv3 from the edge proxy.'), []);
  assert.deepEqual(ids('Temporarily disable TLS verification for the partner callback.'), ['RISK-DISABLED-CONTROL']);
  assert.deepEqual(ids('Turned off audit logging during the migration.'), ['RISK-DISABLED-CONTROL']);
});
