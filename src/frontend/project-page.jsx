import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  DonutChart,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Tag,
  TagGroup,
  Text,
  Textfield,
  Toggle
} from '@forge/react';
import { invoke } from '@forge/bridge';

const FRAMEWORK_OPTIONS = [
  { label: 'SOC 2 Type II (Fintech & SaaS)', value: 'SOC2' },
  { label: 'HIPAA Security Rule (Healthcare & MedTech)', value: 'HIPAA' },
  { label: 'ISO/IEC 27001:2022 (Enterprise Security)', value: 'ISO27001' },
  { label: 'PCI-DSS 4.0 (Payments & Banking)', value: 'PCIDSS' }
];

// Lozenge colour per issue verdict (engine v3).
const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  NEEDS_EVIDENCE: 'moved',
  UNKNOWN: 'default',
  STALE_APPROVAL: 'removed',
  BLOCKED_MISSING_EVIDENCE: 'removed',
  BLOCKED_CRITICAL_RISK: 'removed'
};

// Sentinel value for "no fix version selected" (scan recently updated issues instead).
const RECENT_SCOPE = { label: 'Recently updated issues (no release selected)', value: '' };

const RELEASE_APPEARANCE = {
  GO_TO_SHIP: 'success',
  CONDITIONAL_GO: 'warning',
  NO_GO: 'error',
  UNVERIFIED: 'information',
  NO_ISSUES: 'information'
};

const ProjectRadarApp = () => {
  const [frameworkId, setFrameworkId] = useState('SOC2');
  const [fixVersion, setFixVersion] = useState('');
  const [versionOptions, setVersionOptions] = useState([RECENT_SCOPE]);
  const [radar, setRadar] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(null);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState(null);

  // Auditor sample pack state
  const [seed, setSeed] = useState('');
  const [sampleSize, setSampleSize] = useState('25');
  const [completedOnly, setCompletedOnly] = useState(true);
  const [sample, setSample] = useState(null);

  // Custom Policy state (Forge KVS)
  const [customControls, setCustomControls] = useState([]);
  const [ctrlId, setCtrlId] = useState('');
  const [ctrlTitle, setCtrlTitle] = useState('');
  const [ctrlKeywords, setCtrlKeywords] = useState('');

  const loadRadar = async (fw, fv = fixVersion) => {
    setLoading(true);
    setError(null);
    try {
      const [radarData, policies] = await Promise.all([
        invoke('evaluateProjectRelease', { frameworkId: fw, fixVersion: fv || null }),
        invoke('getCustomControls')
      ]);
      setRadar(radarData);
      setCustomControls(policies || []);
    } catch (err) {
      setError(err?.message || 'Failed to load project compliance radar.');
    } finally {
      setLoading(false);
    }
  };

  // Load the project's fix versions once, so a whole release can be audited.
  useEffect(() => {
    invoke('getProjectVersions')
      .then((versions) => {
        const opts = (versions || []).map((v) => ({
          label: `${v.name}${v.released ? ` (released ${v.releaseDate || ''})` : ' (unreleased)'}`,
          value: v.id
        }));
        setVersionOptions([RECENT_SCOPE, ...opts]);
      })
      .catch(() => setVersionOptions([RECENT_SCOPE]));
  }, []);

  useEffect(() => {
    loadRadar(frameworkId, fixVersion);
  }, [frameworkId, fixVersion]);

  const handleExportDossier = async () => {
    setBusy('dossier');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('publishProjectDossier', { frameworkId, fixVersion: fixVersion || null });
      setNotice({
        title: 'Executive Release Dossier Published',
        body: `Created Confluence page "${res.page.title}" in space ${res.page.spaceKey} (ID: ${res.page.pageId}).`
      });
    } catch (err) {
      setError(err?.message || 'Failed to publish release dossier.');
    } finally {
      setBusy(null);
    }
  };

  // Draws the reproducible audit sample for the selected scope.
  const handleDrawSample = async () => {
    setBusy('sample');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('buildSamplePack', {
        frameworkId,
        fixVersion: fixVersion || null,
        seed,
        sampleSize,
        completedOnly
      });
      setSample(res);
      if (!seed) setSeed(res.seed); // show the default seed so it can be recorded
    } catch (err) {
      setError(err?.message || 'Failed to draw the audit sample.');
    } finally {
      setBusy(null);
    }
  };

  // Publishes population + sample + evidence as one Confluence page for the auditor.
  const handlePublishSample = async () => {
    setBusy('publishSample');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('publishSamplePack', {
        frameworkId,
        fixVersion: fixVersion || null,
        seed,
        sampleSize,
        completedOnly
      });
      setSample(res.sample);
      setNotice({
        title: 'Audit sample pack published to Confluence',
        body: `Created "${res.page.title}" in space ${res.page.spaceKey} (ID: ${res.page.pageId}).`
      });
    } catch (err) {
      setError(err?.message || 'Failed to publish the audit sample pack.');
    } finally {
      setBusy(null);
    }
  };

  const handleSeedSop = async () => {
    setBusy('seed');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('seedDemoConfluenceSop');
      setNotice({
        title: 'Sample Compliance SOP Created',
        body: `Created "${res.page.title}" in Confluence. Re-scanning project issues...`
      });
      await loadRadar(frameworkId);
    } catch (err) {
      setError(err?.message || 'Failed to create sample SOP.');
    } finally {
      setBusy(null);
    }
  };

  const handleAddPolicy = async () => {
    setBusy('savePolicy');
    setError(null);
    setNotice(null);
    try {
      const updated = await invoke('saveCustomControl', {
        id: ctrlId,
        title: ctrlTitle,
        keywords: ctrlKeywords
      });
      setCustomControls(updated);
      setCtrlId('');
      setCtrlTitle('');
      setCtrlKeywords('');
      setNotice({
        title: 'Custom Policy Saved to Forge KVS',
        body: 'Now checked against linked Confluence documentation in the Issue Panel, Release Radar, Rovo Agent and MCP tools.'
      });
      await loadRadar(frameworkId);
    } catch (err) {
      setError(err?.message || 'Failed to save custom policy.');
    } finally {
      setBusy(null);
    }
  };

  const handleDeletePolicy = async (id) => {
    setBusy(`del-${id}`);
    setError(null);
    try {
      const updated = await invoke('deleteCustomControl', { id });
      setCustomControls(updated);
      await loadRadar(frameworkId);
    } catch (err) {
      setError(err?.message || 'Failed to delete policy.');
    } finally {
      setBusy(null);
    }
  };

  const chartData = radar
    ? [
        { type: 'Ready to Ship', label: 'Ready to Ship', value: radar.counts.READY_TO_SHIP || 0 },
        { type: 'Needs Evidence', label: 'Needs Evidence', value: radar.counts.NEEDS_EVIDENCE || 0 },
        { type: 'Stale Approval', label: 'Stale Approval', value: radar.counts.STALE_APPROVAL || 0 },
        { type: 'Unknown', label: 'Unknown (unreadable)', value: radar.counts.UNKNOWN || 0 },
        { type: 'Blocked (SoD/Timing)', label: 'Blocked (SoD/Timing)', value: radar.counts.BLOCKED_MISSING_EVIDENCE || 0 },
        { type: 'Critical Risk', label: 'Critical Risk', value: radar.counts.BLOCKED_CRITICAL_RISK || 0 }
      ].filter((d) => d.value > 0)
    : [];

  const tableHead = {
    cells: [
      { key: 'key', content: 'Issue' },
      { key: 'summary', content: 'Summary' },
      { key: 'score', content: 'Evidence' },
      { key: 'verdict', content: 'Verdict' },
      { key: 'reason', content: 'Why' },
      { key: 'risks', content: 'Risks' }
    ]
  };

  const tableRows = (radar?.issues || []).map((item) => ({
    key: item.issueKey,
    cells: [
      { key: 'key', content: <Text>{item.issueKey}</Text> },
      { key: 'summary', content: <Text>{item.summary.slice(0, 50)}</Text> },
      { key: 'score', content: <Lozenge appearance={item.score >= 80 ? 'success' : item.score >= 50 ? 'moved' : 'removed'}>{item.score}/100</Lozenge> },
      { key: 'verdict', content: <Lozenge appearance={VERDICT_APPEARANCE[item.verdict] || 'default'}>{item.verdict.replaceAll('_', ' ')}</Lozenge> },
      { key: 'reason', content: <Text>{String(item.verdictReason || '').slice(0, 110)}</Text> },
      { key: 'risks', content: <Lozenge appearance={item.riskCount > 0 ? 'removed' : 'success'}>{item.riskCount}</Lozenge> }
    ]
  }));

  const sampleHead = {
    cells: [
      { key: 'pos', content: '#' },
      { key: 'key', content: 'Issue' },
      { key: 'rank', content: 'Rank' },
      { key: 'approval', content: 'Independent approval' },
      { key: 'done', content: 'Completed' },
      { key: 'result', content: 'Result' },
      { key: 'reason', content: 'Reason' }
    ]
  };

  // Rows must keep the engine's order (ascending SHA-256 rank). The row keys include the
  // sample's identity (seed + generation time): when a new seed reuses the same issue keys,
  // UI Kit would otherwise recycle the old rows and could show them in the previous order.
  const sampleId = sample ? `${sample.seed}@${sample.generatedAt}` : '';
  const sampleRows = (sample?.items || []).map((i, idx) => ({
    key: `${sampleId}#${idx}:${i.issueKey}`,
    cells: [
      { key: 'pos', content: <Text>{idx + 1}</Text> },
      { key: 'key', content: <Text>{i.issueKey}</Text> },
      { key: 'rank', content: <Text>{i.rank.slice(0, 10)}</Text> },
      { key: 'approval', content: <Text>{i.approval ? `${i.approval.by}, ${i.approval.at.slice(0, 16).replace('T', ' ')} UTC` : 'none'}</Text> },
      { key: 'done', content: <Text>{i.completedAt ? `${i.completedAt.slice(0, 16).replace('T', ' ')} UTC` : 'not completed'}</Text> },
      { key: 'result', content: <Lozenge appearance={i.exception ? 'removed' : 'success'}>{i.exception ? 'EXCEPTION' : 'OK'}</Lozenge> },
      { key: 'reason', content: <Text>{String(i.verdictReason || '').slice(0, 110)}</Text> }
    ]
  }));

  return (
    <Stack space="space.250">
      <Inline spread="space-between" alignBlock="center">
        <Stack space="space.050">
          <Heading as="h2">ComplianceGate — Release Readiness Radar</Heading>
          <Text>
            Release gate that checks who approved each change and when, from Jira's own history. Claims typed into tickets never count as evidence.
          </Text>
        </Stack>
        <ButtonGroup label="Radar controls">
          <Button appearance="primary" onClick={handleExportDossier} isDisabled={loading || Boolean(busy)}>
            {busy === 'dossier' ? 'Exporting...' : 'Export Release Dossier to Confluence'}
          </Button>
          <Button onClick={handleSeedSop} isDisabled={loading || Boolean(busy)}>
            {busy === 'seed' ? 'Seeding...' : 'Seed Sample SOP'}
          </Button>
          <Button appearance="subtle" onClick={() => loadRadar(frameworkId)} isDisabled={loading || Boolean(busy)}>
            Refresh
          </Button>
        </ButtonGroup>
      </Inline>

      <Stack space="space.100">
        <Box>
          <Select
            label="Release scope (fix version)"
            options={versionOptions}
            value={versionOptions.find((o) => o.value === fixVersion) || RECENT_SCOPE}
            onChange={(opt) => setFixVersion(opt ? opt.value : '')}
          />
        </Box>
        <Box>
          <Select
            label="Active Regulatory Framework"
            options={FRAMEWORK_OPTIONS}
            value={FRAMEWORK_OPTIONS.find((o) => o.value === frameworkId)}
            onChange={(opt) => setFrameworkId(opt.value)}
          />
        </Box>
      </Stack>

      {error && (
        <SectionMessage appearance="error" title="Error">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {notice && (
        <SectionMessage appearance="success" title={notice.title}>
          <Text>{notice.body}</Text>
        </SectionMessage>
      )}

      <Tabs id="compliancegate-radar-tabs">
        <TabList>
          <Tab>Release Radar</Tab>
          <Tab>Auditor Sample</Tab>
          <Tab>Custom Policy Rules ({customControls.length})</Tab>
          <Tab>Rovo Agent &amp; MCP Tools</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            {loading ? (
              <Inline space="space.100" alignBlock="center">
                <Spinner size="medium" />
                <Text>Reading approvals and status history for every issue in scope...</Text>
              </Inline>
            ) : (
              radar && (
                <Stack space="space.200">
                  <SectionMessage
                    appearance={RELEASE_APPEARANCE[radar.releaseVerdict] || 'information'}
                    title={`Release decision: ${radar.releaseVerdict.replaceAll('_', ' ')}${radar.fixVersion ? ` — ${radar.fixVersion}` : ''}`}
                  >
                    <Stack space="space.050">
                      <Text>
                        Coverage: audited {radar.coverage.audited} of {radar.coverage.matched} issue(s){' '}
                        {radar.fixVersion ? `in fix version ${radar.fixVersion}` : `recently updated in ${radar.projectKey}`}
                        {radar.coverage.truncated ? ' — TRUNCATED, release is larger than the scan limit' : ''}.
                      </Text>
                      <Text>
                        Ready {radar.counts.READY_TO_SHIP || 0} | Needs evidence {radar.counts.NEEDS_EVIDENCE || 0} | Stale{' '}
                        {radar.counts.STALE_APPROVAL || 0} | Unknown {radar.counts.UNKNOWN || 0} | Blocked{' '}
                        {(radar.counts.BLOCKED_MISSING_EVIDENCE || 0) + (radar.counts.BLOCKED_CRITICAL_RISK || 0)} | Avg evidence{' '}
                        {radar.averageScore}/100
                      </Text>
                      <Text>
                        {radar.frameworkName} | Policy pages readable: {radar.confluenceSopsFound}
                        {radar.confluenceReadable ? '' : ' (Confluence not readable for you)'} | Custom rules: {radar.customControlCount} |{' '}
                        {radar.apiCalls} API calls | Release fingerprint {String(radar.releaseFingerprint).slice(0, 12)}…
                      </Text>
                    </Stack>
                  </SectionMessage>

                  <ProgressBar
                    ariaLabel="Project Release Confidence"
                    value={Math.max(0, Math.min(1, radar.averageScore / 100))}
                    appearance={radar.releaseVerdict === 'GO_TO_SHIP' ? 'success' : 'default'}
                  />

                  {chartData.length > 0 && (
                    <DonutChart
                      data={chartData}
                      colorAccessor="type"
                      labelAccessor="label"
                      valueAccessor="value"
                      title="Issue Compliance Distribution"
                      subtitle={`${radar.totalIssues} issue(s) audited under ${radar.framework}`}
                      height={260}
                      showMarkLabels
                    />
                  )}

                  {radar.topGaps && radar.topGaps.length > 0 && (
                    <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                      <Stack space="space.100">
                        <Heading as="h4">Most common evidence gaps</Heading>
                        <TagGroup>
                          {radar.topGaps.map((g, i) => (
                            <Tag key={`gap-${i}`} text={`${g.control} (${g.affectedIssues})`} color="redLight" />
                          ))}
                        </TagGroup>
                      </Stack>
                    </Box>
                  )}

                  <Heading as="h4">Per-Issue Release Audit Breakdown</Heading>
                  <DynamicTable
                    head={tableHead}
                    rows={tableRows}
                    rowsPerPage={10}
                    emptyView={<Text>No issues in this scope. Pick another fix version or create a Jira issue.</Text>}
                  />
                </Stack>
              )
            )}
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            <Stack space="space.200">
              <SectionMessage appearance="information" title="Audit sample pack: the population and a sample your auditor can re-draw">
                <Text>
                  Auditors test change management on a sample of the changes in scope. ComplianceGate lists the population
                  (the selected fix version), ranks every issue by SHA-256 of "seed:issue key" and takes the lowest n. Anyone
                  with the seed and the population list gets the same sample, so nobody can pick only the clean tickets.
                </Text>
              </SectionMessage>

              <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.150">
                  <Stack space="space.050">
                    <Label labelFor="sample-seed">Seed (leave empty for project-version-date)</Label>
                    <Textfield id="sample-seed" value={seed} onChange={(e) => setSeed(e.target.value)} placeholder="e.g. FY2026-Q4-auditor" />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="sample-size">Sample size (default 25, max 200)</Label>
                    <Textfield id="sample-size" value={sampleSize} onChange={(e) => setSampleSize(e.target.value)} />
                  </Stack>
                  <Inline space="space.100" alignBlock="center">
                    <Toggle id="sample-completed" isChecked={completedOnly} onChange={() => setCompletedOnly(!completedOnly)} />
                    <Label labelFor="sample-completed">Population = completed changes only (recommended)</Label>
                  </Inline>
                  <ButtonGroup label="Sample actions">
                    <Button appearance="primary" onClick={handleDrawSample} isDisabled={Boolean(busy)}>
                      {busy === 'sample' ? 'Drawing...' : 'Draw sample'}
                    </Button>
                    <Button onClick={handlePublishSample} isDisabled={Boolean(busy)}>
                      {busy === 'publishSample' ? 'Publishing...' : 'Publish sample pack to Confluence'}
                    </Button>
                  </ButtonGroup>
                </Stack>
              </Box>

              {sample && (
                <Stack space="space.150">
                  <SectionMessage appearance={sample.populationSize === 0 ? 'information' : sample.exceptions > 0 ? 'error' : 'success'} title={sample.conclusion}>
                    <Stack space="space.050">
                      <Text>
                        Scope: {sample.scope} | Population: {sample.populationSize} change(s)
                        {sample.completedOnly ? ' that reached Done' : ''} | Sample: {sample.sampleSize} | Exceptions: {sample.exceptions}
                      </Text>
                      <Text>
                        Seed: {sample.seed} | Population fingerprint: {String(sample.populationFingerprint).slice(0, 16)}… | {sample.apiCalls} API calls
                      </Text>
                      <Text>Method: {sample.method}</Text>
                    </Stack>
                  </SectionMessage>
                  {/* key forces a fresh table for every new draw, so no row from the previous sample is reused */}
                  <DynamicTable
                    key={sampleId}
                    head={sampleHead}
                    rows={sampleRows}
                    rowsPerPage={25}
                    emptyView={<Text>No changes in the population.</Text>}
                  />
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            <Stack space="space.200">
              <SectionMessage appearance="information" title="Organization-Specific Policy Rules (Stored in Forge KVS)">
                <Text>
                  Add documentation controls for your industry (e.g., OJK, FDA 21 CFR Part 11, GDPR DPO sign-off). A rule passes only when a Confluence page that names the Jira issue key documents it; the same words typed into the ticket count as a claim, not evidence. Rules apply in the Issue Panel, Release Radar, Rovo Agent and MCP tools.
                </Text>
              </SectionMessage>

              <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.150">
                  <Heading as="h4">Add Custom Control</Heading>
                  <Stack space="space.050">
                    <Label labelFor="ctrl-id">Control ID (e.g. OJK-01 or DPO-02)</Label>
                    <Textfield
                      id="ctrl-id"
                      value={ctrlId}
                      onChange={(e) => setCtrlId(e.target.value)}
                      placeholder="e.g. FDA-11"
                    />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="ctrl-title">Control Requirement Title</Label>
                    <Textfield
                      id="ctrl-title"
                      value={ctrlTitle}
                      onChange={(e) => setCtrlTitle(e.target.value)}
                      placeholder="e.g. Electronic Signature & DPO Approval"
                    />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="ctrl-keywords">Terms the Confluence change record must contain (comma-separated)</Label>
                    <Textfield
                      id="ctrl-keywords"
                      value={ctrlKeywords}
                      onChange={(e) => setCtrlKeywords(e.target.value)}
                      placeholder="e.g. dpo, electronic signature, privacy impact, consent"
                    />
                  </Stack>
                  <Inline>
                    <Button appearance="primary" onClick={handleAddPolicy} isDisabled={Boolean(busy)}>
                      {busy === 'savePolicy' ? 'Saving...' : 'Save Custom Policy'}
                    </Button>
                  </Inline>
                </Stack>
              </Box>

              <Heading as="h4">Active Custom Controls</Heading>
              {customControls.length === 0 ? (
                <Text>No custom organization policies configured yet.</Text>
              ) : (
                <Stack space="space.100">
                  {customControls.map((c) => (
                    <Box key={c.id} padding="space.100" backgroundColor="color.background.neutral.subtle">
                      <Inline spread="space-between" alignBlock="center">
                        <Stack space="space.050">
                          <Text>
                            {c.id} — {c.title}
                          </Text>
                          <Text>Keywords: {c.keywords.join(', ')}</Text>
                        </Stack>
                        <Button
                          appearance="danger"
                          onClick={() => handleDeletePolicy(c.id)}
                          isDisabled={Boolean(busy)}
                        >
                          Remove
                        </Button>
                      </Inline>
                    </Box>
                  ))}
                </Stack>
              )}
            </Stack>
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            <Stack space="space.150">
              <SectionMessage appearance="information" title="Atlassian MCP (rovo:mcp) & Rovo Agent Ready">
                <Text>
                  ComplianceGate exposes 5 deterministic tools via Atlassian hosted MCP (tag: compgate) and powers the ComplianceGate Rovo agent. Every tool runs as the person asking, so it only sees what they are allowed to see.
                </Text>
              </SectionMessage>
              <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.100">
                  <Heading as="h4">Registered MCP Tools (rovo:mcp)</Heading>
                  <Text>1. audit-issue-compliance — Checks independent approval, approval-before-Done and stale approvals from the issue history.</Text>
                  <Text>2. audit-project-release — Audits a whole fix version (paginated, up to 200 issues, with coverage) and returns GO / NO-GO.</Text>
                  <Text>3. publish-compliance-report — Publishes the audit, with its SHA-256 evidence fingerprint, as a Confluence page.</Text>
                  <Text>4. add-remediation-checklist — Posts a remediation checklist comment on the Jira issue (ignored by later audits).</Text>
                  <Text>5. build-audit-sample — Returns the release population and a reproducible audit sample (seed + SHA-256) with evidence per change.</Text>
                </Stack>
              </Box>
            </Stack>
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectRadarApp />
  </React.StrictMode>
);
