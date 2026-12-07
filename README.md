# ComplianceGate — Cross-Product Regulatory Release Readiness & Ship Confidence Engine

> Built for **Codegeist 2026: Build with context. Ship with confidence.**
> **Runs 100% on Atlassian Forge** (`nodejs24.x` • Jira + Confluence + Forge KVS + Rovo Agent + Atlassian MCP `rovo:mcp` + `SKILL.md`) — zero external API keys or third-party servers required.

---

## What ComplianceGate Solves

In regulated industries (**Fintech, Healthcare/MedTech, Banking, and Enterprise SaaS**), engineering changes tracked in **Jira** frequently drift out of sync with Standard Operating Procedures (SOPs) and governance policies maintained in **Confluence**. Teams discover missing evidence—or dangerous shortcuts like skipped peer reviews and disabled encryption—only when an external auditor flags a violation.

**ComplianceGate** connects Jira execution context with Confluence policy context directly inside Atlassian Cloud to compute a deterministic **Ship Confidence Score (0–100)** before any change ships.

---

## Key Capabilities

1. **Cross-Product Jira + Confluence Context Engine (`src/compliance/engine.js`)**
   - Built-in control matrices for **SOC 2 Type II**, **HIPAA Security Rule**, **ISO/IEC 27001:2022**, and **PCI-DSS 4.0**.
   - Strongly consistent Confluence SOP scanning via Confluence REST API v2 (`/wiki/api/v2/pages`).
   - Source-attributed **Evidence Citations** pointing to exact verified keywords across Jira Summary, Description, Comments, Labels, and linked Confluence SOPs.

2. **Negation-Aware Anti-Pattern Risk Detector**
   - Understands negation (e.g., *"no encryption"*, *"without audit log"*, *"skipped peer review"* do **not** earn positive compliance points).
   - Flags critical release anti-patterns (`RISK-BYPASS-REVIEW`, `RISK-PLAINTEXT-DATA`, `RISK-DISABLED-CONTROL`, `RISK-UNRESOLVED-TODO`) with automatic score penalties and a `BLOCKED_CRITICAL_RISK` verdict.

3. **Jira Issue Panel (`ComplianceGate`)**
   - Instant **Ship Confidence Score**, visual `ProgressBar`, and **Forge KVS Historical Score Delta** (`+37 vs prev`).
   - **1-Click Seed Sample SOP** — creates a realistic enterprise compliance SOP in Confluence so judges can verify cross-product context on a brand-new site in 5 seconds.
   - **1-Click Post Checklist to Jira** — posts a structured Atlassian Document Format (ADF) remediation comment listing missing controls and risk flags.
   - **1-Click Publish Audit to Confluence** — generates an XML-escaped, auditor-ready compliance report page in Confluence.

4. **Jira Project Page (`ComplianceGate Radar`)**
   - Scans up to 25 project issues simultaneously to produce an executive **GO TO SHIP / CONDITIONAL GO / NO GO** release decision.
   - Interactive UI Kit **`DonutChart`**, **`DynamicTable`**, recurring control gap analytics, and **1-Click Export Release Dossier to Confluence**.
   - **Custom Organization Policy Rules (Forge KVS)** — add custom industry rules (e.g., FDA 21 CFR Part 11, GDPR DPO sign-off, OJK) enforced across Jira, Rovo, and MCP.

5. **Rovo Agent (`rovo:agent`) + Atlassian Hosted MCP (`rovo:mcp`) + [`SKILL.md`](./SKILL.md)**
   - Exposes 4 tools to both **ComplianceGate Assistant** (Rovo Agent) and external MCP clients (Claude, Cursor, VS Code, Antigravity):
     - `audit-issue-compliance`
     - `audit-project-release`
     - `publish-compliance-report`
     - `add-remediation-checklist`

---

## Quick Judge Evaluation Guide (Zero Configuration Needed)

1. Install **ComplianceGate** onto your test site (install into **both Jira and Confluence** when prompted so cross-product SOP scanning and report publishing work seamlessly).
2. Open any Jira project (or create one) and create two test issues:
   - **Compliant issue:** Summary `"Enable OAuth RBAC and AES encryption with audit log"`, Description `"Added peer review approval, staging test, and rollback plan with KMS TLS encryption."`
   - **Risky hotfix issue:** Summary `"Urgent payment hotfix"`, Description `"Skipped peer review, disabled encryption, and used plaintext password temporarily."`
3. Open the first issue and click the **ComplianceGate** issue panel icon:
   - Switch between **SOC 2**, **HIPAA**, **ISO 27001**, and **PCI-DSS 4.0**.
   - Click **Seed Sample SOP** to create a sample SOP in Confluence and watch `Confluence SOPs scanned` jump to `1` with a `+delta vs prev` KVS badge!
   - Click **Publish Audit to Confluence** and **Post Checklist to Jira**.
4. Open the second issue's **ComplianceGate** panel to see the **Negation & Anti-Pattern Detector** block the release (`BLOCKED CRITICAL RISK`, Score `0/100`).
5. Click **ComplianceGate Radar** in the Jira project left sidebar to view the **`DonutChart`**, project-wide **`DynamicTable`**, add a **Custom Policy Rule (Forge KVS)**, and click **Export Release Dossier to Confluence**.
6. Optionally open **Rovo Chat** and select **ComplianceGate Assistant** (or connect an external MCP client using [`SKILL.md`](./SKILL.md)) and ask: *"Check issue KEY-1 for HIPAA readiness."*

---

## Local Development & Verification

```bash
npm install
node --test test/engine.test.mjs
forge lint
forge deploy -e production
```
