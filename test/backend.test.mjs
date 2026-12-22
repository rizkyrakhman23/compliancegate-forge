// Backend wiring tests: runs src/index.js resolvers against fake Jira/Confluence responses (asUser only).
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';

const APP = '../src';
const calls = [];
const store = new Map();
let routes = {};

function route(strings, ...vals) {
  let s = strings[0];
  vals.forEach((v, i) => { s += encodeURIComponent(String(v)) + strings[i + 1]; });
  return s;
}
const respond = (body, status = 200) => ({ ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
function handle(path, opts) {
  calls.push(path);
  for (const [prefix, fn] of Object.entries(routes)) {
    if (path.startsWith(prefix)) return fn(path, opts);
  }
  return respond({ error: 'no route ' + path }, 404);
}
const asUser = () => ({ requestJira: async (p, o) => handle(p, o), requestConfluence: async (p, o) => handle(p, o) });

let appCalls = 0;
const asApp = () => { appCalls += 1; return asUser(); };
mock.module('@forge/api', { defaultExport: { asUser, asApp }, namedExports: { route } });
mock.module('@forge/kvs', { namedExports: { kvs: { get: async (k) => store.get(k), set: async (k, v) => store.set(k, v) } } });
class Resolver { constructor() { this.d = {}; } define(n, f) { this.d[n] = f; } getDefinitions() { return this.d; } }
mock.module('@forge/resolver', { defaultExport: Resolver });

const { handler, auditProjectReleaseAction, buildAuditSampleAction, validateIndependentApproval } = await import(APP + '/index.js');

const DEV = { accountId: 'dev', displayName: 'Dana Dev', accountType: 'atlassian' };
const REV = { accountId: 'rev', displayName: 'Rina Reviewer', accountType: 'atlassian' };
const adf = (t) => ({ type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: t }] }] });
function mkIssue(n, approved) {
  return {
    key: `PAY-${n}`,
    fields: {
      summary: `Change ${n}`, description: adf('RBAC and encryption'), labels: [],
      assignee: DEV, reporter: DEV, status: { name: 'Done', statusCategory: { key: 'done' } }, fixVersions: [{ id: '100', name: '2.4', released: false }],
      comment: { total: approved ? 1 : 0, comments: approved ? [{ id: 'c1', author: REV, created: '2026-12-20T10:00:00.000+0000', body: adf('Approved') }] : [] }
    },
    changelog: { total: 1, histories: [{ author: DEV, created: '2026-12-20T12:00:00.000+0000', items: [{ field: 'status', fieldId: 'status', to: '10001', toString: 'Done' }] }] }
  };
}

test('fix version scan paginates to 60/60 and uses asUser only', async () => {
  const all = Array.from({ length: 60 }, (_, i) => mkIssue(i + 1, i % 2 === 0));
  calls.length = 0;
  routes = {
    '/rest/api/3/status': () => respond([{ id: '10001', statusCategory: { key: 'done' } }, { id: '3', statusCategory: { key: 'indeterminate' } }]),
    '/rest/api/3/project/PAY/versions': () => respond([{ id: '100', name: '2.4', released: false }]),
    '/rest/api/3/search/jql': (p) => {
      const page = p.includes('nextPageToken=') ? Number(decodeURIComponent(p.split('nextPageToken=')[1])) : 0;
      const slice = all.slice(page * 50, page * 50 + 50);
      const next = page * 50 + 50 < all.length ? String(page + 1) : undefined;
      return respond({ issues: slice, nextPageToken: next, isLast: !next });
    },
    '/wiki/api/v2/pages': () => respond({ results: [{ id: '9', title: 'PAY-1 change record', version: { number: 2 }, body: { storage: { value: '<p>PAY-1 uses AES-256 encryption via KMS</p>' } } }] })
  };
  const res = await handler.evaluateProjectRelease({ payload: { fixVersion: '2.4' }, context: { extension: { project: { key: 'PAY' } } } });
  assert.equal(res.coverage.audited, 60);
  assert.equal(res.coverage.matched, 60);
  assert.equal(res.fixVersion, '2.4');
  assert.equal(res.counts.READY_TO_SHIP, 30);
  assert.equal(res.counts.BLOCKED_MISSING_EVIDENCE, 30);
  assert.equal(res.releaseVerdict, 'NO_GO');
  assert.ok(calls.some((c) => c.includes('fixVersion%20%3D%20100')), 'JQL uses version id');
  console.log('API calls for 60 issues:', res.apiCalls, calls.filter((c) => c.startsWith('/rest/api/3/search')).length, 'search pages');
});

test('single issue panel audit + history + checklist ignored', async () => {
  const iss = mkIssue(1, true);
  let posted = null;
  routes = {
    '/rest/api/3/status': () => respond([{ id: '10001', statusCategory: { key: 'done' } }]),
    '/rest/api/3/issue/PAY-1/comment': (p, o) => { posted = JSON.parse(o.body).body; return respond({ id: 'c99' }, 201); },
    '/rest/api/3/issue/PAY-1': () => respond(iss),
    '/wiki/api/v2/pages': () => respond({ results: [] }, 403)
  };
  const ctx = { context: { extension: { issue: { key: 'PAY-1' } } }, payload: { frameworkId: 'SOC2' } };
  const a = await handler.evaluateIssue(ctx);
  assert.equal(a.verdict, 'READY_TO_SHIP');
  assert.ok(a.controls.filter((c) => c.kind === 'documentation').every((c) => c.status === 'UNKNOWN'), 'confluence 403 -> UNKNOWN docs');
  await handler.postRemediationChecklist(ctx);
  assert.ok(posted);
  // Simulate the checklist comment now present (posted as the same user, dev)
  iss.fields.comment.comments.push({ id: 'c99', author: DEV, created: '2026-12-21T10:00:00.000+0000', body: posted });
  iss.fields.comment.total = 2;
  const b = await handler.evaluateIssue(ctx);
  assert.equal(b.verdict, a.verdict);
  assert.equal(b.score, a.score);
  assert.equal(b.scoreDelta, 0);
});

test('forbidden issue gives a clear permission error; MCP action returns {error}', async () => {
  routes = { '/rest/api/3/issue/SEC-1': () => respond({}, 403), '/rest/api/3/status': () => respond([]), '/wiki/api/v2/pages': () => respond({ results: [] }) };
  await assert.rejects(handler.evaluateIssue({ context: { extension: { issue: { key: 'SEC-1' } } }, payload: {} }), /do not have permission/);
  const r = await auditProjectReleaseAction({ projectKey: 'bad key' });
  assert.match(r.error, /Invalid Jira project key/);
});

test('sample pack over a 60-issue fix version: 25 sampled from 60 completed, reproducible, MCP action compact', async () => {
  const all = Array.from({ length: 60 }, (_, i) => mkIssue(i + 1, i % 2 === 0));
  routes = {
    '/rest/api/3/status': () => respond([{ id: '10001', statusCategory: { key: 'done' } }]),
    '/rest/api/3/project/PAY/versions': () => respond([{ id: '100', name: '2.4', released: false }]),
    '/rest/api/3/search/jql': (p) => {
      const page = p.includes('nextPageToken=') ? Number(decodeURIComponent(p.split('nextPageToken=')[1])) : 0;
      const next = page * 50 + 50 < all.length ? String(page + 1) : undefined;
      return respond({ issues: all.slice(page * 50, page * 50 + 50), nextPageToken: next, isLast: !next });
    },
    '/wiki/api/v2/pages': () => respond({ results: [] })
  };
  const ctx = { context: { extension: { project: { key: 'PAY' } } }, payload: { fixVersion: '2.4', seed: 'Q4-audit', sampleSize: '25' } };
  const a = await handler.buildSamplePack(ctx);
  const b = await handler.buildSamplePack(ctx);
  assert.equal(a.populationSize, 60);
  assert.equal(a.sampleSize, 25);
  assert.deepEqual(a.items.map((i) => i.issueKey), b.items.map((i) => i.issueKey));
  assert.equal(a.exceptions, a.items.filter((i) => i.verdict !== 'READY_TO_SHIP').length);
  const noSeed = await handler.buildSamplePack({ ...ctx, payload: { fixVersion: '2.4' } });
  assert.match(noSeed.seed, /^PAY-2\.4-\d{4}-\d{2}-\d{2}$/);
  const mcp = await buildAuditSampleAction({ projectKey: 'PAY', fixVersion: '2.4', seed: 'Q4-audit' });
  assert.equal(mcp.population, undefined);
  assert.equal(mcp.populationKeys.length, 60);
  assert.deepEqual(mcp.items.map((i) => i.issueKey), a.items.map((i) => i.issueKey));
});

test('user-triggered paths never use asApp', () => {
  assert.equal(appCalls, 0);
});

test('workflow validator blocks Done without independent approval, allows it with one, fails closed on errors', async () => {
  const open = (approved, extraHistory = []) => {
    const iss = mkIssue(7, approved);
    iss.fields.status = { name: 'In Progress', statusCategory: { key: 'indeterminate' } };
    iss.changelog = { total: 1 + extraHistory.length, histories: [{ author: DEV, created: '2026-12-20T09:00:00.000+0000', items: [{ field: 'status', to: '3', toString: 'In Progress' }] }, ...extraHistory] };
    return iss;
  };
  let current = open(false);
  routes = {
    '/rest/api/3/status': () => respond([{ id: '10001', statusCategory: { key: 'done' } }, { id: '3', statusCategory: { key: 'indeterminate' } }]),
    '/rest/api/3/issue/PAY-7': () => respond(current)
  };
  const before = appCalls;
  const blocked = await validateIndependentApproval({ issue: { key: 'PAY-7' } });
  assert.equal(blocked.result, false);
  assert.match(blocked.errorMessage, /no independent approval/);
  assert.ok(appCalls > before, 'validator runs as the app');

  current = open(true);
  assert.deepEqual(await validateIndependentApproval({ issue: { key: 'PAY-7' } }), { result: true });

  current = open(true, [{ author: DEV, created: '2026-12-20T11:00:00.000+0000', items: [{ field: 'description', toString: 'x' }] }]);
  const stale = await validateIndependentApproval({ issue: { key: 'PAY-7' } });
  assert.equal(stale.result, false);
  assert.match(stale.errorMessage, /stale/);

  routes = { '/rest/api/3/status': () => respond([]), '/rest/api/3/issue/PAY-7': () => respond({}, 500) };
  const err = await validateIndependentApproval({ issue: { key: 'PAY-7' } });
  assert.equal(err.result, false, 'fails closed');
});
