# ComplianceGate — proof before production

> Built for **Codegeist 2026: Build with context. Ship with confidence.**
> Runs entirely on Atlassian Forge (`nodejs24.x`): Jira issue panel + project page, Confluence, Forge KVS, a Rovo agent and Atlassian MCP (`rovo:mcp`). No external servers, no API keys, no data leaves Atlassian.
>
> **Demo video (2:13):** https://youtu.be/kvaGWHn2x20

---

## The problem

In a SOC 2, ISO 27001 or PCI DSS audit, the change-management question is always the same:
*for each change that went to production, show me who approved it, that the approver was not the person who made the change, and that the approval happened before the change shipped.*

Teams answer it by hand, ticket by ticket, from Jira history and screenshots. Most "compliance" tools on Jira make this worse: they score a ticket by the words in it, so a ticket that says *"RBAC, encryption, audit log, peer review"* looks compliant even though nobody reviewed anything.

ComplianceGate 1.x had the same flaw. On 22 Dec 2026 we probed our own engine and found that:

| Probe (v2 engine) | v2 result | v3 result |
|---|---|---|
| Ticket that only lists compliance keywords | 100, READY TO SHIP | NEEDS EVIDENCE (claims marked CLAIMED, 0 points) |
| Plain ticket, then ComplianceGate's own checklist posted as a comment | 0 → **100**, READY TO SHIP | unchanged (the app ignores its own output) |
| "We did not have time this sprint for any encryption, rbac…" | 88, READY TO SHIP | not credited (negation in the clause) |
| Assignee comments "Approved" on their own change | not checked | BLOCKED (segregation of duties) |

v3 is a rewrite of the engine around one rule: **claims are not evidence.**

## How v3 decides

**Change evidence: read only from Jira's own records** (comment authors, timestamps, the changelog, assignee, reporter, fix versions). Mapped to SOC 2 CC8.1, ISO/IEC 27001 A.8.32, PCI DSS 6.5:

| Control | VERIFIED when | Otherwise |
|---|---|---|
| CHG-1 Independent approval | A human who is neither the assignee nor the reporter comments "Approved"/"LGTM", or moves the issue to an approval status | `FAIL` on self-approval or completion without approval, `MISSING` while still open |
| CHG-2 Approved before completion | The approval timestamp is earlier than the changelog transition into a Done-category status, and not later than the fix version's release date | `FAIL` (retroactive approval), `PENDING` while open |
| CHG-3 Approval still matches the change | No summary, description or fix-version edit after the last approval | `STALE`: re-approval required |

Requests such as "can you approve?", quoted text, comments by apps and later "revoked" comments do not count as approvals.

**Technical controls** (encryption, access control, logging, testing; four per framework, plus your own custom rules in Forge KVS) are `DOCUMENTED` only when a Confluence page that names the issue key says so, with the page version cited. The same words typed into the ticket show as `CLAIMED` and earn nothing.

**Verdicts:** `READY_TO_SHIP`, `NEEDS_EVIDENCE`, `STALE_APPROVAL`, `UNKNOWN` (a source could not be read, so no guess), `BLOCKED_MISSING_EVIDENCE`, `BLOCKED_CRITICAL_RISK` (ticket text admits a skipped review, disabled control or plaintext secret). Every audit carries the reason in one sentence and a SHA-256 fingerprint of the evidence it used.

**Release decision:** the Radar audits a whole **fix version** (paginated with `nextPageToken`, up to 200 issues) and reports coverage ("audited 60 of 60"). Any blocked or stale issue makes the release `NO_GO`; unreadable evidence makes it `UNVERIFIED`; it is `GO_TO_SHIP` only when every issue is ready.

**Change timeline:** the issue panel shows every event the verdict rests on, in order: status moves, edits, approvals, with self-approvals, approvals after Done and edits after approval flagged in red. It is the History tab an auditor would otherwise read by hand.

**Workflow gate (prevention, not just detection):** add the `ComplianceGate: independent approval required` validator to a transition such as *Done*. Jira then refuses the transition, with the reason, unless someone other than the assignee and reporter approved the change, the approval is not stale, and the ticket states no critical risk. If the evidence cannot be read, the gate stays closed.

**Auditor sample pack:** for the audit itself, the Radar's *Auditor Sample* tab lists the **population** (every completed change in the fix version, with a SHA-256 fingerprint of the key list) and draws a **reproducible sample**: each issue is ranked by `SHA-256("<seed>:<issueKey>")` and the lowest *n* are taken (default 25). Anyone with the seed and the population list can re-draw the same sample in a spreadsheet, so nobody can hand-pick the clean tickets. Each sampled change shows its independent approver, approval and completion times, and whether it is an exception and why. One click publishes the whole pack to Confluence for the auditor.

**Permissions:** every request a person triggers (panel, Radar, sample, Rovo, MCP) runs with `api.asUser()`. ComplianceGate sees only what that person can see, and a restricted page or issue becomes `UNKNOWN`, not a pass. The one exception is the workflow validator: Jira runs it during the transition, so it reads that single issue (fields, changelog, comments) with `api.asApp()`, writes nothing, and only returns allow or block.

## Where to find it

1. **Jira issue panel `ComplianceGate`**: verdict and reason, change timeline, change evidence with who/when, technical controls (documented vs claimed), risk statements, score history from Forge KVS, *Publish Audit to Confluence*, *Post Checklist to Jira*.
2. **Jira project page `ComplianceGate Radar`**: pick a fix version, get GO / NO-GO with coverage, a donut of verdicts, a per-issue table with reasons, *Export Release Dossier to Confluence*; the *Auditor Sample* tab (population, seed, sample, exceptions, *Publish sample pack to Confluence*); custom policy rules.
3. **Workflow validator** `ComplianceGate: independent approval required` (Project settings → Workflows → Done transition → Rules → Add validator).
4. **Rovo agent `ComplianceGate Assistant` + Atlassian MCP** (tag `compgate`, see [`SKILL.md`](./SKILL.md)): `audit-issue-compliance`, `audit-project-release` (accepts `fixVersion`), `build-audit-sample`, `publish-compliance-report`, `add-remediation-checklist`.

## Try it in five minutes (judges)

You need two users on the site (any second account works as the reviewer).

1. Install ComplianceGate into Jira and Confluence. In a Jira project create a fix version `2.4` and three issues in it, all assigned to you:
   - **A** `Rotate payment gateway credentials`, description `RBAC, AES-256 encryption, audit log, peer review done`.
   - **B** `Update card tokenization timeout`.
   - **C** `Hotfix: refund endpoint`, description `Skipped peer review, will add tests later`.
2. Open **A** → the panel says `NEEDS EVIDENCE`: the description is listed as claims, no approval yet. Click *Post Checklist to Jira*, then *Re-scan*: the verdict does not move.
3. On **B**, comment `Approved` yourself → `BLOCKED MISSING EVIDENCE` (self-approval). Sign in as the second user and comment `Approved`, then move **B** to Done as yourself → `READY TO SHIP`.
4. Edit **B**'s description → `STALE APPROVAL`, with who edited it and when.
5. **C** → `BLOCKED CRITICAL RISK`.
6. Open **ComplianceGate Radar**, choose fix version `2.4` → `NO GO`, coverage `3 of 3`, reasons per issue. Click *Export Release Dossier to Confluence*.
7. Open the *Auditor Sample* tab, type any seed and click *Draw sample*; draw again with the same seed and get the same sample. Click *Publish sample pack to Confluence*.
8. In Rovo chat, pick *ComplianceGate Assistant* and ask: *"Is fix version 2.4 ready to ship?"*

## What is verified, and what is not claimed

- Verified by tests (`npm test`, 36 tests): every row of the probe table above; self-approval, retroactive approval, approval after the release date, revoked approval, approval by status transition, stale and re-approved changes, unreadable history and Confluence giving `UNKNOWN`, fingerprint stability, output escaping, the change timeline (self-approval, late approval, edit after approval), "Disable TLS 1.0/1.1" treated as hardening while "disable TLS verification" is flagged; the audit sample is identical for the same seed whatever order Jira returns issues in, and a test re-performs the selection independently exactly as the Confluence page instructs. A backend test runs the real resolvers against a fake Jira: a 60-issue fix version is audited 60/60 in 5 API calls, and no user-triggered path calls `asApp()`.
- Verified live on our Jira Cloud site (22 Dec 2026, project PAY, fix version 2.4, two real users): keyword-only ticket → `NEEDS EVIDENCE` 0/100 with every technical control `CLAIMED`; posting our checklist and re-scanning → unchanged; assignee's own "Approved" → `BLOCKED MISSING EVIDENCE` (self-approval); second user's "Approved" then Done → `READY TO SHIP`; description edited after approval → `STALE APPROVAL`; Done without approval → blocked; "Skipped peer review" → `BLOCKED CRITICAL RISK`; Radar on fix version 2.4 (13 issues) → `NO GO`, "audited 13 of 13", 4 API calls; auditor sample with seed `FY2026-Q4-auditor` → 3 exceptions in 10, order re-computed independently in Python matched row by row, sample pack published to Confluence; with the validator on the Done transition, Jira rejected PAY-1 ("has no independent approval") and PAY-4 ("approval is stale") and accepted PAY-6 (independent approval).
- Verified live in Rovo (22 Dec 2026, on an Atlassian Forge demo site with Rovo enabled, project PLAT, fix version 4.1, five issues set up as ready / claims only / critical risk / stale / no approval): *"Is fix version 4.1 of project PLAT ready to ship?"* → `NO_GO`, 1 of 5 ready, with the correct verdict for each issue; *"Draw an audit sample ... with seed PLAT-4.1-Q1-audit"* → population 3, order PLAT-33512, PLAT-33514, PLAT-33510, matching an independent Python re-computation.
- Not tested live: the `rovo:mcp` endpoint from an external MCP client, and the Rovo actions `publish-compliance-report` and `add-remediation-checklist` (the same functions are exercised by the panel, the Radar and the tests).
- Fixed after the live run: the Auditor Sample table could keep the previous draw's row order when a second seed was drawn on the same page (UI Kit reused rows with the same keys). The sampler itself was correct; rows now carry the draw's identity and a `#` column, and the re-draw was checked live.
- Not claimed: ComplianceGate does not certify compliance and does not replace an auditor. It reads approvals from Jira comments and status transitions only, not from Bitbucket/GitHub pull requests or CI. Technical-control checks are text checks on linked Confluence pages, so they prove a control was documented, not that it was implemented.

## Development

```bash
npm install
npm test        # engine + backend wiring tests
npx eslint src
forge lint
forge deploy --non-interactive -e development
```
