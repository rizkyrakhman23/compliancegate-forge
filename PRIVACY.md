# ComplianceGate Privacy Policy

Last updated: December 7, 2026

## 1. Runs 100% on Atlassian Infrastructure
ComplianceGate is built on Atlassian Forge and operates exclusively within Atlassian Cloud infrastructure (**Runs on Atlassian**). The app makes **zero external network egress calls** and never transmits Jira or Confluence content to any third-party server or external AI service.

## 2. Data Accessed
To compute Ship Confidence Scores and generate compliance audit reports, ComplianceGate accesses:
- Jira issue summaries, descriptions, comments, and labels within the authorized Atlassian site.
- Confluence page titles and storage content for SOP cross-referencing and publishing audit reports.

## 3. Data Stored (Forge KVS)
ComplianceGate stores only minimal, non-personal application state inside Atlassian-hosted Forge Key-Value Storage (`@forge/kvs`):
- Numerical audit score snapshots per Jira issue key (`score`, `verdict`, `evaluatedAt`) for historical delta tracking.
- Custom compliance policy definitions (`control ID`, `title`, `keywords`) configured by project administrators.

ComplianceGate does **not** store end-user personal data (PII), emails, or credentials.

## 4. Data Deletion & Support
Uninstalling ComplianceGate from your Atlassian site removes access immediately. For questions or support, contact: **rizkyrakhman@gmail.com**.
