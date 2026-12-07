---
name: compliancegate-mcp
description: Audit Jira issues and entire project releases against Confluence SOPs for SOC2, HIPAA, ISO-27001, and PCI-DSS 4.0 readiness via the ComplianceGate Atlassian MCP server (rovo:mcp).
---

# ComplianceGate Atlassian MCP Skill

Use this skill whenever an engineer, compliance officer, or AI coding agent wants to verify whether a Jira issue or full project release is compliant and safe to ship in a regulated industry (Fintech, Healthcare, MedTech, Banking, Enterprise).

## Supported Frameworks
- `SOC2` — SOC 2 Type II (Fintech & Cloud SaaS)
- `HIPAA` — HIPAA Security Rule (Healthcare & MedTech)
- `ISO27001` — ISO/IEC 27001:2022 (Enterprise Security)
- `PCIDSS` — PCI-DSS 4.0 (Payments & Banking)
- Plus any custom organization controls saved in ComplianceGate Forge Storage (KVS).

## Available `rovo:mcp` Tools

1. `audit-issue-compliance(issueKey, frameworkId?)`
   - Cross-checks Jira issue summary, description, comments, labels, and linked Confluence SOPs.
   - Detects critical anti-patterns (e.g. skipped peer review, plaintext credentials, disabled encryption/auth, unresolved security TODOs) using negation-aware parsing.
   - Returns **Ship Confidence Score (0–100)**, **verdict** (`READY_TO_SHIP`, `CONDITIONAL_REVIEW`, `BLOCKED_MISSING_EVIDENCE`, `BLOCKED_CRITICAL_RISK`), **risk flags**, and **evidence citations**.

2. `audit-project-release(projectKey, frameworkId?)`
   - Scans up to 25 recent issues in a Jira project against Confluence SOPs.
   - Returns an executive **GO / CONDITIONAL_GO / NO_GO** release decision, average Ship Confidence Score, blocker breakdown, and top recurring control gaps.

3. `publish-compliance-report(issueKey, frameworkId?)`
   - Generates and publishes an immutable, structured ComplianceGate Audit Report page directly to Confluence.

4. `add-remediation-checklist(issueKey, frameworkId?)`
   - Writes an actionable ADF remediation checklist comment onto the target Jira issue detailing every missing control and critical risk flag.

## Recommended Agent Workflow
1. Call `audit-issue-compliance` before merging or deploying a regulated change.
2. If `verdict` is `BLOCKED_CRITICAL_RISK` or `BLOCKED_MISSING_EVIDENCE`, call `add-remediation-checklist` so the issue owner has an immediate checklist in Jira.
3. Before sprint release cut, run `audit-project-release` to confirm zero release blockers across the project.
4. Once `READY_TO_SHIP`, call `publish-compliance-report` to archive evidence in Confluence for external auditors.
