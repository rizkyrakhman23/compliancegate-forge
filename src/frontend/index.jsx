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

const STATUS_APPEARANCE = {
  PASS: 'success',
  PARTIAL: 'inprogress',
  MISSING: 'removed'
};

const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  CONDITIONAL_REVIEW: 'warning',
  BLOCKED_MISSING_EVIDENCE: 'error',
  BLOCKED_CRITICAL_RISK: 'error'
};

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
        title: 'Published Audit Report to Confluence',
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
        title: 'Remediation Checklist Posted to Jira',
        body: `Added structured remediation checklist comment (#${res.comment.commentId}) on ${res.comment.issueKey}.`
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
        title: 'Sample Compliance SOP Created in Confluence',
        body: `Created "${res.page.title}". Re-scanning issue to cross-check Confluence context...`
      });
      await runAudit(frameworkId);
    } catch (err) {
      setError(err?.message || 'Failed to create sample Confluence SOP.');
    } finally {
      setBusyAction(null);
    }
  };

  const progressAppearance =
    !audit ? 'default' : audit.score >= 80 && audit.riskFlags.length === 0 ? 'success' : 'default';

  return (
    <Stack space="space.200">
      <Inline spread="space-between" alignBlock="center">
        <Heading as="h3">ComplianceGate — Ship Confidence</Heading>
        {audit && (
          <Inline space="space.100" alignBlock="center">
            {audit.scoreDelta !== null && audit.scoreDelta !== 0 && (
              <Lozenge appearance={audit.scoreDelta > 0 ? 'success' : 'removed'}>
                {audit.scoreDelta > 0 ? `+${audit.scoreDelta}` : `${audit.scoreDelta}`} vs prev
              </Lozenge>
            )}
            <Lozenge
              appearance={
                audit.verdict === 'READY_TO_SHIP'
                  ? 'success'
                  : audit.verdict === 'CONDITIONAL_REVIEW'
                    ? 'moved'
                    : 'removed'
              }
            >
              Score: {audit.score}/100
            </Lozenge>
          </Inline>
        )}
      </Inline>

      {audit && (
        <ProgressBar
          ariaLabel="Ship Confidence Score"
          value={Math.max(0, Math.min(1, audit.score / 100))}
          appearance={progressAppearance}
        />
      )}

      <Select
        label="Regulatory Framework"
        options={FRAMEWORK_OPTIONS}
        value={FRAMEWORK_OPTIONS.find((o) => o.value === frameworkId)}
        onChange={(opt) => setFrameworkId(opt.value)}
      />

      {error && (
        <SectionMessage appearance="error" title="ComplianceGate Error">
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
          <Text>Cross-checking Jira issue, Confluence SOPs, and risk anti-patterns...</Text>
        </Inline>
      ) : (
        audit && (
          <Stack space="space.150">
            <SectionMessage
              appearance={VERDICT_APPEARANCE[audit.verdict] || 'information'}
              title={`Verdict: ${audit.verdict.replaceAll('_', ' ')}`}
            >
              <Stack space="space.050">
                <Text>
                  Framework: {audit.frameworkName} | Confluence SOPs scanned: {audit.confluenceDocsLinked}
                </Text>
                <Text>
                  {audit.gaps.length === 0
                    ? 'All required controls verified with zero critical anti-patterns.'
                    : `${audit.gaps.length} finding(s) require attention before release sign-off.`}
                </Text>
              </Stack>
            </SectionMessage>

            {audit.confluenceTitles && audit.confluenceTitles.length > 0 && (
              <Box padding="space.100" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.050">
                  <Text>Cross-Referenced Confluence SOPs:</Text>
                  <TagGroup>
                    {audit.confluenceTitles.map((t, idx) => (
                      <Tag key={`sop-${idx}`} text={t.slice(0, 48)} color="blueLight" />
                    ))}
                  </TagGroup>
                </Stack>
              </Box>
            )}

            {audit.riskFlags && audit.riskFlags.length > 0 && (
              <SectionMessage appearance="error" title={`Risk Anti-Patterns Detected (${audit.riskFlags.length})`}>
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

            {audit.controls.map((ctrl) => (
              <Box key={ctrl.id} padding="space.100" backgroundColor="color.background.neutral.subtle">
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
                      <Lozenge appearance={STATUS_APPEARANCE[ctrl.status] || 'default'}>
                        {ctrl.status}
                      </Lozenge>
                    </Inline>
                  </Inline>
                  <Text>{ctrl.recommendation}</Text>
                  {ctrl.citations && ctrl.citations.length > 0 && (
                    <TagGroup>
                      {ctrl.citations.map((cit, idx) => {
                        const shortSource = cit.source.startsWith('Confluence SOP:')
                          ? 'Confluence SOP'
                          : cit.source.replace('Jira ', '');
                        return (
                          <Tag
                            key={`${ctrl.id}-cit-${idx}`}
                            text={`${shortSource}: "${cit.keyword}"`}
                            color="greenLight"
                          />
                        );
                      })}
                    </TagGroup>
                  )}
                </Stack>
              </Box>
            ))}

            <ButtonGroup label="ComplianceGate actions">
              <Button appearance="primary" onClick={handlePublish} isDisabled={Boolean(busyAction)}>
                {busyAction === 'publish' ? 'Publishing...' : 'Publish Audit to Confluence'}
              </Button>
              <Button onClick={handlePostChecklist} isDisabled={Boolean(busyAction)}>
                {busyAction === 'checklist' ? 'Posting...' : 'Post Checklist to Jira'}
              </Button>
              {audit.confluenceDocsLinked === 0 && (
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
