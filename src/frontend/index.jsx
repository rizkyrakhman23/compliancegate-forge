import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  Heading,
  Inline,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tag,
  TagGroup,
  Text
} from '@forge/react';
import { invoke } from '@forge/bridge';

const FRAMEWORK_OPTIONS = [
  { label: 'SOC 2 Type II (Fintech & SaaS)', value: 'SOC2' },
  { label: 'HIPAA Security Rule (Healthcare & MedTech)', value: 'HIPAA' },
  { label: 'ISO/IEC 27001:2022 (Enterprise Security)', value: 'ISO27001' },
  { label: 'PCI-DSS 4.0 (Payments & Banking)', value: 'PCIDSS' }
];

// Lozenge colour per control status. VERIFIED / DOCUMENTED are the only passing states.
const STATUS_APPEARANCE = {
  VERIFIED: 'success',
  DOCUMENTED: 'success',
  PENDING: 'inprogress',
  CLAIMED: 'moved',
  UNKNOWN: 'default',
  STALE: 'removed',
  FAIL: 'removed',
  MISSING: 'removed'
};

// SectionMessage appearance per issue verdict.
const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  NEEDS_EVIDENCE: 'warning',
  UNKNOWN: 'information',
  STALE_APPROVAL: 'error',
  BLOCKED_MISSING_EVIDENCE: 'error',
  BLOCKED_CRITICAL_RISK: 'error'
};

// Lozenge colour and label per timeline event kind (see engine.js "Change timeline").
const TIMELINE_STYLE = {
  status: { appearance: 'default', text: 'STATUS' },
  done: { appearance: 'success', text: 'DONE' },
  edit: { appearance: 'default', text: 'EDIT' },
  'stale-edit': { appearance: 'removed', text: 'EDIT AFTER APPROVAL' },
  approval: { appearance: 'success', text: 'APPROVED' },
  'late-approval': { appearance: 'removed', text: 'APPROVED AFTER DONE' },
  'self-approval': { appearance: 'removed', text: 'SELF-APPROVAL' }
};

/** Formats an ISO timestamp as "MM-DD HH:MM UTC" for compact timeline rows. */
const shortTime = (isoText) => `${String(isoText).slice(5, 16).replace('T', ' ')} UTC`;

/** One control row: id, title, points, status, explanation and evidence/claim tags. */
const ControlRow = ({ ctrl }) => (
  <Box padding="space.100" backgroundColor="color.background.neutral.subtle">
    <Stack space="space.050">
      <Inline spread="space-between" alignBlock="center">
        <Inline space="space.100" alignBlock="center">
          <Text>
            {ctrl.id} — {ctrl.title}
          </Text>
          {ctrl.isCustom && <Lozenge appearance="new">CUSTOM POLICY</Lozenge>}
        </Inline>
        <Inline space="space.100" alignBlock="center">
          <Lozenge appearance="default">
            {ctrl.earnedPoints}/{ctrl.weight}
          </Lozenge>
          <Lozenge appearance={STATUS_APPEARANCE[ctrl.status] || 'default'}>{ctrl.status}</Lozenge>
        </Inline>
      </Inline>
      <Text>{ctrl.recommendation}</Text>
      {ctrl.evidence && ctrl.evidence.length > 0 && (
        <TagGroup>
          {ctrl.evidence.map((ev, idx) => (
            <Tag key={`${ctrl.id}-ev-${idx}`} text={`${ev.who}: ${ev.what} @ ${String(ev.when).slice(0, 16)}`} color="greenLight" />
          ))}
        </TagGroup>
      )}
      {ctrl.citations && ctrl.citations.length > 0 && (
        <TagGroup>
          {ctrl.citations.map((cit, idx) => (
            <Tag key={`${ctrl.id}-cit-${idx}`} text={`${cit.source.slice(0, 40)}: "${cit.keyword}"`} color="greenLight" />
          ))}
        </TagGroup>
      )}
      {ctrl.claim && ctrl.status === 'CLAIMED' && (
        <TagGroup>
          <Tag text={`Claim only — ${ctrl.claim.source}: "${ctrl.claim.keyword}"`} color="yellowLight" />
        </TagGroup>
      )}
    </Stack>
  </Box>
);

const App = () => {
  const [frameworkId, setFrameworkId] = useState('SOC2');
  const [audit, setAudit] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState(null);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState(null);

  const runAudit = async (selectedFramework) => {
    setLoading(true);
    setError(null);
    try {
      const res = await invoke('evaluateIssue', { frameworkId: selectedFramework });
      setAudit(res);
    } catch (err) {
      setError(err?.message || 'Failed to evaluate compliance.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runAudit(frameworkId);
  }, [frameworkId]);

  const handlePublish = async () => {
    setBusyAction('publish');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('publishAuditToConfluence', { frameworkId });
      setAudit((prev) => ({ ...prev, ...res.auditResult }));
      setNotice({
        title: 'Audit report published to Confluence',
        body: `Created page "${res.page.title}" in space ${res.page.spaceKey} (ID: ${res.page.pageId}).`
      });
    } catch (err) {
      setError(err?.message || 'Failed to publish report to Confluence.');
    } finally {
      setBusyAction(null);
    }
  };

  const handlePostChecklist = async () => {
    setBusyAction('checklist');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('postRemediationChecklist', { frameworkId });
      setNotice({
        title: 'Remediation checklist posted to Jira',
        body: `Added comment ${res.comment.commentId} on ${res.comment.issueKey}. ComplianceGate ignores its own comments, so this does not change the verdict.`
      });
    } catch (err) {
      setError(err?.message || 'Failed to post remediation checklist.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSeedSop = async () => {
    setBusyAction('seed');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('seedDemoConfluenceSop');
      setNotice({
        title: 'Sample change-management SOP created in Confluence',
        body: `Created "${res.page.title}". Re-scanning...`
      });
      await runAudit(frameworkId);
    } catch (err) {
      setError(err?.message || 'Failed to create sample Confluence SOP.');
    } finally {
      setBusyAction(null);
    }
  };

  const evidenceControls = audit ? audit.controls.filter((c) => c.kind === 'evidence') : [];
  const docControls = audit ? audit.controls.filter((c) => c.kind !== 'evidence') : [];

  return (
    <Stack space="space.200">
      <Inline spread="space-between" alignBlock="center">
        <Heading as="h3">ComplianceGate — Proof before production</Heading>
        {audit && (
          <Inline space="space.100" alignBlock="center">
            {audit.scoreDelta !== null && audit.scoreDelta !== 0 && (
              <Lozenge appearance={audit.scoreDelta > 0 ? 'success' : 'removed'}>
                {audit.scoreDelta > 0 ? `+${audit.scoreDelta}` : `${audit.scoreDelta}`} vs prev
              </Lozenge>
            )}
            <Lozenge appearance={audit.verdict === 'READY_TO_SHIP' ? 'success' : audit.verdict === 'NEEDS_EVIDENCE' ? 'moved' : 'removed'}>
              Evidence: {audit.score}/100
            </Lozenge>
          </Inline>
        )}
      </Inline>

      {audit && (
        <ProgressBar
          ariaLabel="Evidence score"
          value={Math.max(0, Math.min(1, audit.score / 100))}
          appearance={audit.verdict === 'READY_TO_SHIP' ? 'success' : 'default'}
        />
      )}

      <Select
        label="Regulatory Framework"
        options={FRAMEWORK_OPTIONS}
        value={FRAMEWORK_OPTIONS.find((o) => o.value === frameworkId)}
        onChange={(opt) => setFrameworkId(opt.value)}
      />

      {error && (
        <SectionMessage appearance="error" title="ComplianceGate error">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {notice && (
        <SectionMessage appearance="success" title={notice.title}>
          <Text>{notice.body}</Text>
        </SectionMessage>
      )}

      {loading ? (
        <Inline alignBlock="center" space="space.100">
          <Spinner size="medium" />
          <Text>Reading comment authors, status history and linked Confluence pages...</Text>
        </Inline>
      ) : (
        audit && (
          <Stack space="space.150">
            <SectionMessage
              appearance={VERDICT_APPEARANCE[audit.verdict] || 'information'}
              title={`Verdict: ${audit.verdict.replaceAll('_', ' ')}`}
            >
              <Stack space="space.050">
                <Text>{audit.verdictReason}</Text>
                <Text>
                  Framework: {audit.frameworkName} | Linked Confluence pages: {audit.confluenceDocsLinked} | Claims without
                  evidence: {audit.claimsFound}
                </Text>
              </Stack>
            </SectionMessage>

            {audit.timeline && audit.timeline.length > 0 && (
              <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.100">
                  <Heading as="h4">Change timeline (from Jira history)</Heading>
                  {audit.timeline.map((ev, idx) => {
                    const style = TIMELINE_STYLE[ev.kind] || TIMELINE_STYLE.status;
                    return (
                      <Inline key={`tl-${idx}`} space="space.100" alignBlock="center">
                        <Text>{shortTime(ev.at)}</Text>
                        <Lozenge appearance={style.appearance}>{style.text}</Lozenge>
                        <Text>
                          {ev.who}: {ev.label}
                        </Text>
                      </Inline>
                    );
                  })}
                </Stack>
              </Box>
            )}

            {audit.riskFlags && audit.riskFlags.length > 0 && (
              <SectionMessage appearance="error" title={`Risk statements in ticket text (${audit.riskFlags.length})`}>
                <Stack space="space.100">
                  {audit.riskFlags.map((flag) => (
                    <Stack key={flag.id} space="space.050">
                      <Inline space="space.100" alignBlock="center">
                        <Lozenge appearance="removed">{flag.severity}</Lozenge>
                        <Text>
                          {flag.title} (-{flag.penalty} pts)
                        </Text>
                      </Inline>
                      <Text>
                        Found in {flag.source}: "{flag.snippet}"
                      </Text>
                      <Text>Fix: {flag.remediation}</Text>
                    </Stack>
                  ))}
                </Stack>
              </SectionMessage>
            )}

            <Heading as="h4">Change evidence (from Jira's own records)</Heading>
            {evidenceControls.map((ctrl) => (
              <ControlRow key={ctrl.id} ctrl={ctrl} />
            ))}

            <Heading as="h4">Technical controls (documented in Confluence, not claimed in the ticket)</Heading>
            {docControls.map((ctrl) => (
              <ControlRow key={ctrl.id} ctrl={ctrl} />
            ))}

            <Text>
              Evidence fingerprint {String(audit.evidenceFingerprint).slice(0, 16)}… | {audit.apiCalls} API calls | engine{' '}
              {audit.engineVersion}
            </Text>

            <ButtonGroup label="ComplianceGate actions">
              <Button appearance="primary" onClick={handlePublish} isDisabled={Boolean(busyAction)}>
                {busyAction === 'publish' ? 'Publishing...' : 'Publish Audit to Confluence'}
              </Button>
              <Button onClick={handlePostChecklist} isDisabled={Boolean(busyAction)}>
                {busyAction === 'checklist' ? 'Posting...' : 'Post Checklist to Jira'}
              </Button>
              {audit.confluenceTitles && audit.confluenceTitles.length === 0 && (
                <Button appearance="subtle" onClick={handleSeedSop} isDisabled={Boolean(busyAction)}>
                  {busyAction === 'seed' ? 'Seeding SOP...' : 'Seed Sample SOP'}
                </Button>
              )}
              <Button appearance="subtle" onClick={() => runAudit(frameworkId)} isDisabled={loading || Boolean(busyAction)}>
                Re-scan
              </Button>
            </ButtonGroup>
          </Stack>
        )
      )}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
