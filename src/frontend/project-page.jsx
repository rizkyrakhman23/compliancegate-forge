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
  Textfield
} from '@forge/react';
import { invoke } from '@forge/bridge';

const FRAMEWORK_OPTIONS = [
  { label: 'SOC 2 Type II (Fintech & SaaS)', value: 'SOC2' },
  { label: 'HIPAA Security Rule (Healthcare & MedTech)', value: 'HIPAA' },
  { label: 'ISO/IEC 27001:2022 (Enterprise Security)', value: 'ISO27001' },
  { label: 'PCI-DSS 4.0 (Payments & Banking)', value: 'PCIDSS' }
];

const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  CONDITIONAL_REVIEW: 'moved',
  BLOCKED_MISSING_EVIDENCE: 'removed',
  BLOCKED_CRITICAL_RISK: 'removed'
};

const RELEASE_APPEARANCE = {
  GO_TO_SHIP: 'success',
  CONDITIONAL_GO: 'warning',
  NO_GO: 'error',
  NO_ISSUES: 'information'
};

const ProjectRadarApp = () => {
  const [frameworkId, setFrameworkId] = useState('SOC2');
  const [radar, setRadar] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(null);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState(null);

  // Custom Policy state (Forge KVS)
  const [customControls, setCustomControls] = useState([]);
  const [ctrlId, setCtrlId] = useState('');
  const [ctrlTitle, setCtrlTitle] = useState('');
  const [ctrlKeywords, setCtrlKeywords] = useState('');

  const loadRadar = async (fw) => {
    setLoading(true);
    setError(null);
    try {
      const [radarData, policies] = await Promise.all([
        invoke('evaluateProjectRelease', { frameworkId: fw }),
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

  useEffect(() => {
    loadRadar(frameworkId);
  }, [frameworkId]);

  const handleExportDossier = async () => {
    setBusy('dossier');
    setError(null);
    setNotice(null);
    try {
      const res = await invoke('publishProjectDossier', { frameworkId });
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
        body: 'Now enforced across Jira Issue Panel, Release Radar, Rovo Agent, and Atlassian MCP.'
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
        { type: 'Conditional Review', label: 'Conditional Review', value: radar.counts.CONDITIONAL_REVIEW || 0 },
        { type: 'Blocked (Evidence)', label: 'Blocked (Evidence)', value: radar.counts.BLOCKED_MISSING_EVIDENCE || 0 },
        { type: 'Critical Risk', label: 'Critical Risk', value: radar.counts.BLOCKED_CRITICAL_RISK || 0 }
      ].filter((d) => d.value > 0)
    : [];

  const tableHead = {
    cells: [
      { key: 'key', content: 'Issue' },
      { key: 'summary', content: 'Summary' },
      { key: 'score', content: 'Ship Confidence' },
      { key: 'verdict', content: 'Verdict' },
      { key: 'risks', content: 'Risk Flags' },
      { key: 'gaps', content: 'Missing Controls' }
    ]
  };

  const tableRows = (radar?.issues || []).map((item) => ({
    key: item.issueKey,
    cells: [
      { key: 'key', content: <Text>{item.issueKey}</Text> },
      { key: 'summary', content: <Text>{item.summary.slice(0, 65)}</Text> },
      { key: 'score', content: <Lozenge appearance={item.score >= 80 ? 'success' : item.score >= 50 ? 'moved' : 'removed'}>{item.score}/100</Lozenge> },
      { key: 'verdict', content: <Lozenge appearance={VERDICT_APPEARANCE[item.verdict] || 'default'}>{item.verdict.replaceAll('_', ' ')}</Lozenge> },
      { key: 'risks', content: <Lozenge appearance={item.riskCount > 0 ? 'removed' : 'success'}>{item.riskCount}</Lozenge> },
      { key: 'gaps', content: <Text>{item.gapCount}</Text> }
    ]
  }));

  return (
    <Stack space="space.250">
      <Inline spread="space-between" alignBlock="center">
        <Stack space="space.050">
          <Heading as="h2">ComplianceGate — Release Readiness Radar</Heading>
          <Text>
            Cross-product regulatory release gate scanning Jira issues, Confluence SOPs, and custom KVS policies.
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

      <Select
        label="Active Regulatory Framework"
        options={FRAMEWORK_OPTIONS}
        value={FRAMEWORK_OPTIONS.find((o) => o.value === frameworkId)}
        onChange={(opt) => setFrameworkId(opt.value)}
      />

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
          <Tab>Custom Policy Rules ({customControls.length})</Tab>
          <Tab>Rovo Agent &amp; MCP Tools</Tab>
        </TabList>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            {loading ? (
              <Inline space="space.100" alignBlock="center">
                <Spinner size="medium" />
                <Text>Auditing project issues against Confluence SOPs...</Text>
              </Inline>
            ) : (
              radar && (
                <Stack space="space.200">
                  <SectionMessage
                    appearance={RELEASE_APPEARANCE[radar.releaseVerdict] || 'information'}
                    title={`Release Decision: ${radar.releaseVerdict.replaceAll('_', ' ')} — Avg Ship Confidence: ${radar.averageScore}/100`}
                  >
                    <Text>
                      Scanned {radar.totalIssues} issue(s) in {radar.projectKey} against {radar.frameworkName} | Confluence SOPs linked: {radar.confluenceSopsFound} | Custom org rules active: {radar.customControlCount}.
                    </Text>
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
                      subtitle={`${radar.totalIssues} issue(s) evaluated under ${radar.framework}`}
                      height={260}
                      showMarkLabels
                    />
                  )}

                  {radar.topGaps && radar.topGaps.length > 0 && (
                    <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                      <Stack space="space.100">
                        <Heading as="h4">Top Recurring Control Gaps</Heading>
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
                    emptyView={<Text>No issues found in this project yet. Create a Jira issue to begin auditing.</Text>}
                  />
                </Stack>
              )
            )}
          </Box>
        </TabPanel>

        <TabPanel>
          <Box paddingBlockStart="space.200">
            <Stack space="space.200">
              <SectionMessage appearance="information" title="Organization-Specific Policy Rules (Stored in Forge KVS)">
                <Text>
                  Add custom compliance controls tailored to your industry (e.g., OJK, FDA 21 CFR Part 11, GDPR DPO sign-off). Rules saved here automatically evaluate across the Jira Issue Panel, Release Radar, Rovo Agent, and Atlassian MCP tools.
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
                    <Label labelFor="ctrl-keywords">Required Evidence Keywords (comma-separated)</Label>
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
                  ComplianceGate exposes 4 deterministic compliance tools via Atlassian hosted MCP (tag: compgate) and powers the built-in ComplianceGate Auditor Rovo Agent.
                </Text>
              </SectionMessage>
              <Box padding="space.150" backgroundColor="color.background.neutral.subtle">
                <Stack space="space.100">
                  <Heading as="h4">Registered MCP Tools (rovo:mcp)</Heading>
                  <Text>1. audit-issue-compliance — Deep single-issue audit with anti-pattern detection &amp; Confluence SOP citations.</Text>
                  <Text>2. audit-project-release — Scans up to 25 project issues and outputs executive GO / NO-GO release confidence.</Text>
                  <Text>3. publish-compliance-report — Publishes an XML-safe immutable audit report page directly to Confluence.</Text>
                  <Text>4. add-remediation-checklist — Writes an actionable ADF remediation checklist comment directly onto Jira.</Text>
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
