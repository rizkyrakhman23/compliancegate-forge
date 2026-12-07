/**
 * ComplianceGate Core Audit Engine v2.0
 *
 * Evaluates Jira issues + linked Confluence SOPs against regulated industry frameworks
 * (SOC2, HIPAA, ISO-27001, PCI-DSS 4.0) plus custom organization KVS policies.
 * Features negation-aware evidence matching, critical anti-pattern detection,
 * evidence snippet citations, project release aggregation, and XML-safe report generation.
 */

export const FRAMEWORKS = {
  SOC2: {
    id: 'SOC2',
    name: 'SOC 2 Type II (Fintech & SaaS)',
    industry: 'Fintech / Cloud SaaS',
    controls: [
      { id: 'CC6.1', title: 'Access Control & Least Privilege', weight: 25, keywords: ['rbac', 'oauth', 'iam', 'permission', 'least privilege', 'mfa', 'access control', 'role-based'] },
      { id: 'CC7.2', title: 'Audit Logging & Anomaly Monitoring', weight: 25, keywords: ['audit log', 'telemetry', 'siem', 'monitoring', 'alerting', 'immutable log', 'trace'] },
      { id: 'CC8.1', title: 'Change Management & Peer Review', weight: 25, keywords: ['peer review', 'approval', 'pull request', 'rollback', 'staging', 'canary', 'sign-off'] },
      { id: 'A1.2', title: 'Encryption & Data Protection', weight: 25, keywords: ['encryption', 'tls', 'aes-256', 'aes', 'kms', 'hsm', 'data protection', 'masking'] }
    ]
  },
  HIPAA: {
    id: 'HIPAA',
    name: 'HIPAA Security Rule (Healthcare & MedTech)',
    industry: 'Healthcare / MedTech',
    controls: [
      { id: '164.312(a)', title: 'ePHI Access Control & Unique User ID', weight: 25, keywords: ['ephi', 'phi', 'rbac', 'mfa', 'unique user', 'session timeout', 'access control', 'oauth'] },
      { id: '164.312(b)', title: 'Audit Controls & Access Trails', weight: 25, keywords: ['audit log', 'audit trail', 'immutable', 'retention', 'access log', 'siem'] },
      { id: '164.312(e)', title: 'Transmission & Storage Encryption', weight: 25, keywords: ['encryption', 'tls', 'aes-256', 'aes', 'kms', 'https', 'baa'] },
      { id: '164.308(a)', title: 'Risk Analysis & Incident Contingency', weight: 25, keywords: ['risk analysis', 'backup', 'disaster recovery', 'incident response', 'rollback', 'contingency'] }
    ]
  },
  ISO27001: {
    id: 'ISO27001',
    name: 'ISO/IEC 27001:2022 (Enterprise Security)',
    industry: 'Enterprise / Regulated Tech',
    controls: [
      { id: 'A.8.9', title: 'Configuration & Hardening Management', weight: 25, keywords: ['hardening', 'baseline', 'configuration', 'terraform', 'iac', 'cis benchmark', 'policy'] },
      { id: 'A.8.15', title: 'Logging & Evidence Retention', weight: 25, keywords: ['audit log', 'evidence', 'retention', 'siem', 'timestamp', 'logging'] },
      { id: 'A.8.24', title: 'Use of Cryptography', weight: 25, keywords: ['cryptography', 'encryption', 'tls', 'kms', 'certificate', 'key rotation', 'aes'] },
      { id: 'A.8.32', title: 'Change Management & Verification', weight: 25, keywords: ['peer review', 'change management', 'qa', 'staging', 'rollback', 'approval', 'sign-off'] }
    ]
  },
  PCIDSS: {
    id: 'PCIDSS',
    name: 'PCI-DSS 4.0 (Payments & Banking)',
    industry: 'Banking / Payments',
    controls: [
      { id: 'REQ-3.5', title: 'Protect Stored Account Data (PAN/Tokenization)', weight: 25, keywords: ['tokenization', 'pan', 'encryption', 'aes-256', 'kms', 'hsm', 'vault', 'masking'] },
      { id: 'REQ-6.3', title: 'Security Vulnerabilities & Code Review', weight: 25, keywords: ['peer review', 'sast', 'dast', 'dependency scan', 'pentest', 'security review', 'rollback'] },
      { id: 'REQ-8.3', title: 'Strong Authentication & MFA', weight: 25, keywords: ['mfa', 'rbac', 'oauth', 'strong auth', 'least privilege', 'iam', 'credential'] },
      { id: 'REQ-10.2', title: 'Audit Logs for Cardholder Data Access', weight: 25, keywords: ['audit log', 'siem', 'tamper-evident', 'logging', 'alerting', 'retention'] }
    ]
  }
};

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
    pattern: /\b(disable(?:d|s|ing)?|turn(?:ed)?\s+off|remove(?:d)?|no)\s+(auth(?:entication)?|rbac|mfa|tls|ssl|encryption|audit\s+log(?:ging)?|logging|rollback)\b/i,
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

export function extractPlainTextFromAdf(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(extractPlainTextFromAdf).join(' ');
  let out = node.text ? `${node.text} ` : '';
  if (Array.isArray(node.content)) {
    out += node.content.map(extractPlainTextFromAdf).join(' ');
  }
  return out;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isNegatedMatch(text, matchIndex) {
  const prefix = text.slice(Math.max(0, matchIndex - 28), matchIndex).toLowerCase();
  return /\b(no|not|without|skip|skipped|skipping|disable|disabled|bypass|bypassed|lacks?|missing|todo:?)\s+$/.test(prefix);
}

function extractSnippet(text, index, length) {
  const start = Math.max(0, index - 30);
  const end = Math.min(text.length, index + length + 45);
  const raw = text.slice(start, end).replace(/\s+/g, ' ').trim();
  return `${start > 0 ? '...' : ''}${raw}${end < text.length ? '...' : ''}`;
}

export function detectRiskFlags(sources) {
  const flags = [];
  const seen = new Set();

  for (const src of sources) {
    const text = src.text || '';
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

function findPositiveEvidence(sources, keywords) {
  const matchedKeywords = [];
  const citations = [];

  for (const kw of keywords) {
    const re = new RegExp(`\\b${escapeRegExp(kw)}\\b`, 'gi');
    let matchedThisKw = false;

    for (const src of sources) {
      const text = src.text || '';
      re.lastIndex = 0;
      let match;
      while ((match = re.exec(text)) !== null) {
        if (!isNegatedMatch(text, match.index)) {
          matchedThisKw = true;
          if (citations.length < 3) {
            citations.push({
              source: src.label,
              keyword: kw,
              snippet: extractSnippet(text, match.index, match[0].length)
            });
          }
          break;
        }
      }
      if (matchedThisKw) break;
    }

    if (matchedThisKw) {
      matchedKeywords.push(kw);
    }
  }

  return { matchedKeywords, citations };
}

export function evaluateCompliance({
  issueKey,
  summary = '',
  descriptionText = '',
  commentsText = '',
  labels = [],
  confluencePages = [],
  frameworkId = 'SOC2',
  customControls = []
}) {
  const framework = FRAMEWORKS[frameworkId] || FRAMEWORKS.SOC2;

  const implementationSources = [
    { label: 'Jira Summary', text: summary },
    { label: 'Jira Description', text: descriptionText },
    { label: 'Jira Comments', text: commentsText },
    { label: 'Jira Labels', text: labels.join(' ') },
    ...confluencePages
      .filter((p) => p.mentionsIssue)
      .map((p) => ({
        label: `Confluence Spec: ${p.title || p.id}`,
        text: `${p.title || ''} ${p.excerpt || ''}`
      }))
  ].filter((s) => s.text && s.text.trim().length > 0);

  const policySopSources = confluencePages
    .filter((p) => !p.mentionsIssue)
    .map((p) => ({
      label: `Confluence SOP: ${p.title || p.id}`,
      text: `${p.title || ''} ${p.excerpt || ''}`
    }))
    .filter((s) => s.text && s.text.trim().length > 0);

  const validCustom = (customControls || []).filter(
    (c) => c && c.id && c.title && Array.isArray(c.keywords) && c.keywords.length > 0
  );
  const allControls = [
    ...framework.controls,
    ...validCustom.map((c) => ({
      id: c.id,
      title: c.title,
      weight: 20,
      keywords: c.keywords,
      isCustom: true
    }))
  ];

  const totalMaxWeight = allControls.reduce((acc, c) => acc + c.weight, 0) || 100;

  const controlResults = allControls.map((ctrl) => {
    const implEvidence = findPositiveEvidence(implementationSources, ctrl.keywords);
    const sopPolicy = findPositiveEvidence(policySopSources, ctrl.keywords);
    const mandatedBySop = sopPolicy.matchedKeywords.length > 0;

    // Require at least 1 real implementation signal on the issue; SOP alignment boosts 1 signal to full coverage
    const effectiveMatches =
      implEvidence.matchedKeywords.length === 0
        ? 0
        : implEvidence.matchedKeywords.length + (mandatedBySop ? 1 : 0);

    const coverageRatio = Math.min(1, effectiveMatches / 2);
    const earnedPoints = Math.round(ctrl.weight * coverageRatio);
    const status = earnedPoints >= ctrl.weight ? 'PASS' : earnedPoints > 0 ? 'PARTIAL' : 'MISSING';

    const citations = [
      ...implEvidence.citations,
      ...(implEvidence.matchedKeywords.length > 0 ? sopPolicy.citations.slice(0, 1) : [])
    ].slice(0, 3);

    let recommendation;
    if (status === 'PASS') {
      recommendation = `Verified via ${citations.map((c) => (c.source.startsWith('Confluence SOP:') ? 'Confluence SOP' : c.source)).filter((v, i, a) => a.indexOf(v) === i).join(' + ')}.`;
    } else if (mandatedBySop && implEvidence.matchedKeywords.length === 0) {
      recommendation = `Policy Drift: Mandated in Confluence SOP, but zero implementation evidence found on ${issueKey}. Add evidence (${ctrl.keywords.slice(0, 3).join(', ')}).`;
    } else {
      recommendation = `Document explicit evidence for ${ctrl.title} (e.g., ${ctrl.keywords.slice(0, 3).join(', ')}) or link an issue spec in Confluence.`;
    }

    return {
      id: ctrl.id,
      title: ctrl.title,
      weight: ctrl.weight,
      earnedPoints,
      status,
      mandatedBySop,
      isCustom: Boolean(ctrl.isCustom),
      matchedKeywords: implEvidence.matchedKeywords,
      citations,
      recommendation
    };
  });

  const riskFlags = detectRiskFlags(implementationSources);
  const totalPenalty = riskFlags.reduce((acc, f) => acc + f.penalty, 0);
  const hasCriticalRisk = riskFlags.some((f) => f.severity === 'CRITICAL');

  const rawEarned = controlResults.reduce((acc, c) => acc + c.earnedPoints, 0);
  const normalizedScore = Math.round((rawEarned / totalMaxWeight) * 100);
  const confluenceBonus = confluencePages.length > 0 && !hasCriticalRisk ? 5 : 0;
  const score = Math.max(0, Math.min(100, normalizedScore + confluenceBonus - totalPenalty));

  let verdict;
  if (hasCriticalRisk) {
    verdict = 'BLOCKED_CRITICAL_RISK';
  } else if (score >= 80) {
    verdict = 'READY_TO_SHIP';
  } else if (score >= 50) {
    verdict = 'CONDITIONAL_REVIEW';
  } else {
    verdict = 'BLOCKED_MISSING_EVIDENCE';
  }

  const gaps = [
    ...riskFlags.map((f) => `[${f.severity} ${f.id}] ${f.title}: ${f.remediation}`),
    ...controlResults
      .filter((c) => c.status !== 'PASS')
      .map((c) => `[${c.id}] ${c.title}: ${c.recommendation}`)
  ];

  return {
    issueKey,
    summary,
    framework: framework.id,
    frameworkName: framework.name,
    industry: framework.industry,
    score,
    verdict,
    confluenceDocsLinked: confluencePages.length,
    confluenceTitles: confluencePages.map((p) => p.title),
    riskFlags,
    controls: controlResults,
    gaps,
    evaluatedAt: new Date().toISOString()
  };
}

export function evaluateProjectRelease(projectKey, issueAudits, frameworkId = 'SOC2') {
  const framework = FRAMEWORKS[frameworkId] || FRAMEWORKS.SOC2;
  const total = issueAudits.length;
  const counts = {
    READY_TO_SHIP: 0,
    CONDITIONAL_REVIEW: 0,
    BLOCKED_MISSING_EVIDENCE: 0,
    BLOCKED_CRITICAL_RISK: 0
  };

  let scoreSum = 0;
  const missingByControl = {};

  for (const a of issueAudits) {
    scoreSum += a.score;
    counts[a.verdict] = (counts[a.verdict] || 0) + 1;
    for (const c of a.controls) {
      if (c.status !== 'PASS') {
        const key = `${c.id} — ${c.title}`;
        missingByControl[key] = (missingByControl[key] || 0) + 1;
      }
    }
  }

  const averageScore = total > 0 ? Math.round(scoreSum / total) : 0;
  const releaseVerdict =
    total === 0
      ? 'NO_ISSUES'
      : counts.BLOCKED_CRITICAL_RISK > 0 || counts.BLOCKED_MISSING_EVIDENCE > 0
        ? 'NO_GO'
        : counts.CONDITIONAL_REVIEW > 0
          ? 'CONDITIONAL_GO'
          : 'GO_TO_SHIP';

  const topGaps = Object.entries(missingByControl)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([control, count]) => ({ control, affectedIssues: count }));

  return {
    projectKey,
    framework: framework.id,
    frameworkName: framework.name,
    totalIssues: total,
    averageScore,
    releaseVerdict,
    counts,
    topGaps,
    issues: issueAudits.map((a) => ({
      issueKey: a.issueKey,
      summary: a.summary,
      score: a.score,
      verdict: a.verdict,
      riskCount: a.riskFlags.length,
      gapCount: a.controls.filter((c) => c.status !== 'PASS').length,
      confluenceDocsLinked: a.confluenceDocsLinked
    })),
    evaluatedAt: new Date().toISOString()
  };
}

export function buildConfluenceAuditHtml(auditResult) {
  const riskSection =
    auditResult.riskFlags && auditResult.riskFlags.length > 0
      ? `<h3>Critical &amp; High Risk Flags</h3><ul>${auditResult.riskFlags
          .map(
            (f) =>
              `<li><strong>[${escapeXml(f.severity)}] ${escapeXml(f.title)}</strong> (${escapeXml(f.source)}): <em>&quot;${escapeXml(f.snippet)}&quot;</em> &rarr; ${escapeXml(f.remediation)}</li>`
          )
          .join('')}</ul>`
      : '<p><strong>Risk Flags:</strong> None detected.</p>';

  const rows = auditResult.controls
    .map(
      (c) =>
        `<tr><td><strong>${escapeXml(c.id)}</strong></td><td>${escapeXml(c.title)}</td><td>${escapeXml(c.status)}</td><td>${c.earnedPoints}/${c.weight}</td><td>${escapeXml(c.recommendation)}</td></tr>`
    )
    .join('');

  return `
<h2>ComplianceGate Audit Report: ${escapeXml(auditResult.issueKey)}</h2>
<p><strong>Summary:</strong> ${escapeXml(auditResult.summary || 'N/A')}<br/>
<strong>Framework:</strong> ${escapeXml(auditResult.frameworkName)}<br/>
<strong>Ship Confidence Score:</strong> ${auditResult.score}/100<br/>
<strong>Verdict:</strong> ${escapeXml(auditResult.verdict)}<br/>
<strong>Confluence SOPs Cross-Checked:</strong> ${auditResult.confluenceDocsLinked}<br/>
<strong>Evaluated At:</strong> ${escapeXml(auditResult.evaluatedAt)}</p>
${riskSection}
<h3>Control Verification Matrix</h3>
<table>
  <thead>
    <tr><th>Control ID</th><th>Requirement</th><th>Status</th><th>Score</th><th>Evidence / Remediation</th></tr>
  </thead>
  <tbody>${rows}</tbody>
</table>
`.trim();
}

export function buildProjectReleaseDossierHtml(releaseSummary) {
  const rows = releaseSummary.issues
    .map(
      (i) =>
        `<tr><td><strong>${escapeXml(i.issueKey)}</strong></td><td>${escapeXml(i.summary)}</td><td>${i.score}/100</td><td>${escapeXml(i.verdict)}</td><td>${i.riskCount}</td><td>${i.gapCount}</td></tr>`
    )
    .join('');

  const topGapsHtml =
    releaseSummary.topGaps.length > 0
      ? `<ul>${releaseSummary.topGaps.map((g) => `<li>${escapeXml(g.control)} (${g.affectedIssues} issue(s))</li>`).join('')}</ul>`
      : '<p>No recurring control gaps detected.</p>';

  return `
<h2>ComplianceGate Release Audit Dossier — Project ${escapeXml(releaseSummary.projectKey)}</h2>
<p><strong>Framework:</strong> ${escapeXml(releaseSummary.frameworkName)}<br/>
<strong>Release Ship Confidence:</strong> ${releaseSummary.averageScore}/100<br/>
<strong>Release Decision:</strong> ${escapeXml(releaseSummary.releaseVerdict)}<br/>
<strong>Issues Evaluated:</strong> ${releaseSummary.totalIssues} (Ready: ${releaseSummary.counts.READY_TO_SHIP}, Conditional: ${releaseSummary.counts.CONDITIONAL_REVIEW}, Blocked: ${releaseSummary.counts.BLOCKED_MISSING_EVIDENCE + releaseSummary.counts.BLOCKED_CRITICAL_RISK})<br/>
<strong>Generated At:</strong> ${escapeXml(releaseSummary.evaluatedAt)}</p>
<h3>Top Recurring Control Gaps</h3>
${topGapsHtml}
<h3>Per-Issue Release Breakdown</h3>
<table>
  <thead>
    <tr><th>Issue</th><th>Summary</th><th>Score</th><th>Verdict</th><th>Risk Flags</th><th>Missing Controls</th></tr>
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
    if (c.status !== 'PASS') {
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
          type: 'text',
          text: `ComplianceGate Remediation Checklist (${auditResult.framework} — Score: ${auditResult.score}/100)`
        }
      ]
    },
    {
      type: 'paragraph',
      content: [
        { type: 'text', text: `Verdict: ${auditResult.verdict.replaceAll('_', ' ')}` }
      ]
    }
  ];

  if (items.length > 0) {
    content.push({ type: 'bulletList', content: items });
  } else {
    content.push({
      type: 'paragraph',
      content: [{ type: 'text', text: 'All compliance controls verified. No remediation items pending.' }]
    });
  }

  return { type: 'doc', version: 1, content };
}
