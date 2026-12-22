---
name: compliancegate-mcp
description: Check change-management evidence for Jira issues and whole fix versions (independent approval, approval before Done, no edits after approval) for SOC 2, ISO 27001, PCI DSS and HIPAA via the ComplianceGate Atlassian MCP server (rovo:mcp).
---

# ComplianceGate Atlassian MCP Skill

Use this skill when an engineer, release manager, auditor or coding agent needs to know whether a Jira change, or a whole release, has real change-management evidence before it ships.

ComplianceGate decides approvals only from Jira's own records: comment authors and timestamps, the status history (changelog), assignee, reporter and fix versions. Words typed into a ticket are reported as claims and never count as evidence. All tools run as the calling user, so they only see what that user can see; anything unreadable is reported as `UNKNOWN`.

## Frameworks
`SOC2`, `ISO27001`, `PCIDSS`, `HIPAA`, plus custom documentation rules saved in ComplianceGate (Forge KVS).

## Tools

1. `audit-issue-compliance(issueKey, frameworkId?)`
   - Returns `verdict` with a one-sentence `verdictReason`: `READY_TO_SHIP`, `NEEDS_EVIDENCE`, `STALE_APPROVAL`, `UNKNOWN`, `BLOCKED_MISSING_EVIDENCE`, `BLOCKED_CRITICAL_RISK`.
   - `controls[]`: `CHG-1` independent approval, `CHG-2` approved before completion, `CHG-3` approval still matches the change (status `VERIFIED`, `PENDING`, `MISSING`, `FAIL`, `STALE` or `UNKNOWN`, with who/when evidence), then technical controls (`DOCUMENTED` from a Confluence page naming the issue, `CLAIMED`, `MISSING` or `UNKNOWN`).
   - `evidenceFingerprint`: SHA-256 of the evidence used.

2. `audit-project-release(projectKey, fixVersion?, frameworkId?)`
   - With `fixVersion` (name or id) audits every issue in that release, paginated up to 200, and reports `coverage` (audited / matched / truncated). Without it, audits the 50 most recently updated issues.
   - Returns `releaseVerdict` `GO_TO_SHIP`, `CONDITIONAL_GO`, `UNVERIFIED` or `NO_GO`, `counts` per verdict, per-issue reasons and recurring evidence gaps.

3. `build-audit-sample(projectKey, fixVersion?, seed?, sampleSize?, frameworkId?)`
   - Population = completed changes in the fix version (keys + SHA-256 population fingerprint). Sample = issues ranked by SHA-256("<seed>:<issueKey>"), lowest n (default 25). The same seed always returns the same sample.
   - Each sampled item: independent approver and time, completion time, verdict, `exception` flag and reason. Always report the seed and population size to the user.

4. `publish-compliance-report(issueKey, frameworkId?)`: publishes the audit and its fingerprint as a Confluence page.

5. `add-remediation-checklist(issueKey, frameworkId?)`: posts a checklist comment on the issue. ComplianceGate ignores its own comments in later audits, so posting it never changes a verdict.

## Recommended workflow
1. Before a release cut, call `audit-project-release` with the `fixVersion`.
2. For each issue that is not `READY_TO_SHIP`, read its `verdictReason`; call `add-remediation-checklist` so the owner knows what to fix.
3. Re-run after fixes. For the audit, call `build-audit-sample` with the seed the auditor chose and share the result.
4. Never describe an issue as compliant yourself; a human reviewer makes the final decision.
