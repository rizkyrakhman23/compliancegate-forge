import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertValidIssueKey,
  assertValidProjectKey,
  escapeXml,
  extractPlainTextFromAdf,
  detectRiskFlags,
  evaluateCompliance,
  evaluateProjectRelease,
  buildConfluenceAuditHtml,
  buildProjectReleaseDossierHtml,
  buildRemediationCommentAdf
} from '../src/compliance/engine.js';

test('assertValidIssueKey and assertValidProjectKey block injection attempts', () => {
  assert.equal(assertValidIssueKey('CD-12'), 'CD-12');
  assert.equal(assertValidProjectKey('FIN_OPS'), 'FIN_OPS');
  assert.throws(() => assertValidIssueKey('CD-1" OR project != "X'), /Invalid Jira issue key/);
  assert.throws(() => assertValidProjectKey('CD; DROP TABLE'), /Invalid Jira project key/);
});

test('extractPlainTextFromAdf extracts nested text nodes cleanly', () => {
  const adf = {
    type: 'doc',
    content: [
      { type: 'paragraph', content: [{ type: 'text', text: 'Enable RBAC and TLS' }] },
      { type: 'paragraph', content: [{ type: 'text', text: 'Immutable audit log enabled' }] }
    ]
  };
  const text = extractPlainTextFromAdf(adf);
  assert.match(text, /Enable RBAC and TLS/);
  assert.match(text, /Immutable audit log enabled/);
});

test('negated phrases do NOT earn positive points even when a global Confluence SOP exists', () => {
  const res = evaluateCompliance({
    issueKey: 'SEC-99',
    summary: 'Quick hotfix to payment endpoint',
    descriptionText: 'Skipped peer review to ship faster. Disabled encryption and stored plaintext password temporarily.',
    confluencePages: [
      { id: '1', title: 'Enterprise SOP', excerpt: 'Enforce RBAC, AES-256 encryption, peer review, and audit log.', mentionsIssue: false }
    ],
    frameworkId: 'SOC2'
  });

  assert.equal(res.verdict, 'BLOCKED_CRITICAL_RISK');
  assert.ok(res.riskFlags.length >= 3, 'Should flag bypass review, disabled encryption, and plaintext password');
  assert.equal(res.score, 0);
  assert.ok(res.controls.every((c) => c.status === 'MISSING'), 'Global SOP must flag Policy Drift, not auto-pass a ticket with zero implementation evidence');
  assert.match(res.controls[0].recommendation, /Policy Drift/);
});

test('evaluateCompliance credits Jira + Confluence SOP evidence with citations across 4 frameworks', () => {
  const res = evaluateCompliance({
    issueKey: 'PAY-10',
    summary: 'Cardholder tokenization vault with MFA and SIEM audit log',
    descriptionText: 'Uses KMS AES-256 encryption, RBAC, and peer review with SAST scan.',
    confluencePages: [{ id: '42', title: 'PCI-DSS Release SOP', excerpt: 'Mandatory retention and alerting for PAN tokenization.' }],
    frameworkId: 'PCIDSS'
  });

  assert.equal(res.framework, 'PCIDSS');
  assert.equal(res.score, 100);
  assert.equal(res.verdict, 'READY_TO_SHIP');
  assert.equal(res.confluenceDocsLinked, 1);
  assert.ok(res.controls.every((c) => c.status === 'PASS'));
  assert.ok(res.controls.some((c) => c.citations.length > 0));
});

test('custom organization controls from KVS are evaluated alongside framework controls', () => {
  const res = evaluateCompliance({
    issueKey: 'IDN-1',
    summary: 'Launch lending module with OAuth RBAC, audit log, peer review, AES encryption',
    descriptionText: 'Approved by DPO with privacy impact assessment.',
    frameworkId: 'SOC2',
    customControls: [
      { id: 'OJK-01', title: 'DPO & Privacy Impact Sign-Off', keywords: ['dpo', 'privacy impact'] }
    ]
  });

  const custom = res.controls.find((c) => c.id === 'OJK-01');
  assert.ok(custom, 'Custom control must appear in results');
  assert.equal(custom.isCustom, true);
  assert.equal(custom.status, 'PASS');
});

test('evaluateProjectRelease aggregates GO / CONDITIONAL / NO_GO accurately', () => {
  const good = evaluateCompliance({
    issueKey: 'CD-1',
    summary: 'OAuth RBAC, audit log telemetry, peer review rollback, TLS KMS encryption',
    frameworkId: 'SOC2'
  });
  const risky = evaluateCompliance({
    issueKey: 'CD-2',
    summary: 'Hotfix',
    descriptionText: 'Bypass peer review and disable auth',
    frameworkId: 'SOC2'
  });

  const summary = evaluateProjectRelease('CD', [good, risky], 'SOC2');
  assert.equal(summary.totalIssues, 2);
  assert.equal(summary.releaseVerdict, 'NO_GO');
  assert.equal(summary.counts.READY_TO_SHIP, 1);
  assert.equal(summary.counts.BLOCKED_CRITICAL_RISK, 1);
  assert.ok(summary.topGaps.length > 0);
});

test('Confluence XHTML builders escape dangerous HTML/XML payloads', () => {
  const audit = evaluateCompliance({
    issueKey: 'CD-7',
    summary: 'Fix <script>alert("xss")</script> & KMS',
    descriptionText: 'Disabled encryption & hardcoded secret <img src=x>',
    frameworkId: 'ISO27001'
  });

  const html = buildConfluenceAuditHtml(audit);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);

  const dossier = buildProjectReleaseDossierHtml(evaluateProjectRelease('CD', [audit], 'ISO27001'));
  assert.doesNotMatch(dossier, /<script>/);
  assert.match(dossier, /ComplianceGate Release Audit Dossier/);
});

test('buildRemediationCommentAdf outputs valid Atlassian Document Format', () => {
  const audit = evaluateCompliance({
    issueKey: 'CD-8',
    summary: 'Minor UI change',
    descriptionText: 'No rollback planned',
    frameworkId: 'HIPAA'
  });
  const adf = buildRemediationCommentAdf(audit);
  assert.equal(adf.type, 'doc');
  assert.equal(adf.version, 1);
  assert.ok(Array.isArray(adf.content) && adf.content.length >= 3);
  assert.equal(detectRiskFlags([{ label: 'desc', text: 'TODO: add encryption later' }])[0].severity, 'HIGH');
  assert.equal(escapeXml('a & b < c'), 'a &amp; b &lt; c');
});
