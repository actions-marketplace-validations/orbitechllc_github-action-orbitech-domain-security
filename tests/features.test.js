'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { run } = require('../index.js');

const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
const DOMAIN_ONLY = fs.readFileSync(path.join(__dirname, '..', 'index.js'), 'utf8').includes("const MODE = 'domain';");
const BUY = DOMAIN_ONLY
  ? 'https://api.orbitechllc.com/buy/domain-posture/starter?src=gh-domain'
  : 'https://api.orbitechllc.com/buy/sbom-shield/starter?src=gh-sbom';
const TRIAL = 'trial-key-not-a-real-secret';
const PAID = 'paid-key-not-a-real-secret';
const GH = 'github-token-not-a-real-secret';
const OIDC = 'oidc-token-not-a-real-secret';
const OIDC_REQUEST = 'oidc-request-not-a-real-secret';
const EXPORT = {
  spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT', name: 'com.github.example/project',
  creationInfo: { created: '2026-01-01T00:00:00Z', creators: ['Tool: GitHub.com-Dependency-Graph'] },
  packages: [
    { name: 'lodash', SPDXID: 'SPDXRef-lodash', versionInfo: '4.17.21', licenseConcluded: 'MIT',
      copyrightText: 'Private copyright note', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.21' }] },
    { name: 'example/project', SPDXID: 'SPDXRef-Repository', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:github/example/project@main' }] }
  ],
  relationships: [{ spdxElementId: 'SPDXRef-Repository', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-lodash' }]
};
const response = (data, status = 200, headers = {}) => new Response(data === undefined ? null : JSON.stringify(data), { status, headers });

function setup(t, inputs = {}, extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'orbitech-new-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const workspace = path.join(dir, 'workspace');
  fs.mkdirSync(workspace);
  fs.copyFileSync(path.join(__dirname, 'sbom.example.json'), path.join(workspace, 'sbom.json'));
  fs.writeFileSync(path.join(workspace, 'package-lock.json'), '{\n  "lodash": "4.17.21"\n}\n');
  fs.writeFileSync(path.join(workspace, 'README.md'), '# Example\n');
  const event = path.join(dir, 'event.json');
  fs.writeFileSync(event, JSON.stringify({ pull_request: { number: 7 } }));
  const env = {
    GITHUB_WORKSPACE: workspace, RUNNER_TEMP: dir,
    GITHUB_OUTPUT: path.join(dir, 'output'), GITHUB_STEP_SUMMARY: path.join(dir, 'summary'),
    GITHUB_REPOSITORY: 'example/project', GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: event,
    GITHUB_SHA: 'a'.repeat(40), GITHUB_REF: 'refs/pull/7/merge',
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://token.actions.example.test/oidc?api-version=2.0',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: OIDC_REQUEST,
    'INPUT_GITHUB-TOKEN': GH,
    ...(DOMAIN_ONLY ? { INPUT_DOMAIN: 'example.com' } : {})
  };
  for (const [k, v] of Object.entries(inputs)) env['INPUT_' + k.toUpperCase()] = String(v);
  Object.assign(env, extra);
  const state = {
    calls: [], logs: [], comments: [], override: null, polls: 0, nextId: 100,
    sbom: structuredClone(fixtures.sbom), domain: structuredClone(fixtures.domain),
    exported: structuredClone(EXPORT)
  };
  state.execute = async () => {
    fs.writeFileSync(env.GITHUB_OUTPUT, '');
    const fetchImpl = async (url, init = {}) => {
      const u = new URL(String(url));
      let body;
      if (init.body) body = JSON.parse(init.body);
      const call = { url: u.href, method: init.method || 'GET', headers: init.headers || {}, body, init };
      state.calls.push(call);
      if (state.override) {
        const custom = await state.override(call);
        if (custom) return custom;
      }
      if (u.hostname === 'token.actions.example.test') return response({ value: OIDC });
      if (u.href === 'https://api.orbitechllc.com/v1/trial/github') {
        return response({ api_key: TRIAL, expires_at: new Date(Date.now() + 3600000).toISOString(),
          trial_limit: 25, trial_remaining: 25, buy_url: BUY });
      }
      if (u.href === 'https://api.orbitechllc.com/v1/sbom-shield/audit') return response(state.sbom);
      if (u.href === 'https://api.orbitechllc.com/v1/domain-posture/assess') return response(state.domain);
      if (u.hostname === 'api.github.com') {
        if (u.pathname.endsWith('/dependency-graph/sbom/generate-report')) {
          return response({ sbom_url: 'https://api.github.com/repos/example/project/dependency-graph/sbom/fetch-report/abc-123' }, 201);
        }
        if (u.pathname.includes('/dependency-graph/sbom/fetch-report/')) {
          state.polls++;
          if (state.polls === 1) return response(undefined, 202);
          return new Response(null, { status: 302, headers: { location: 'https://dgpproduction.blob.core.windows.net/sbom?sig=signed-private-download' } });
        }
        if (u.pathname === '/user') return response({ message: 'Resource not accessible by integration' }, 403);
        if (u.pathname.endsWith('/code-scanning/sarifs')) return response({ id: 'upload-123' }, 202);
        if (u.pathname === '/repos/example/project/issues/7/comments') {
          if (call.method === 'GET') {
            const page = Number(u.searchParams.get('page') || 1);
            return response(state.comments.slice((page - 1) * 100, page * 100));
          }
          if (call.method === 'POST') {
            const c = { id: state.nextId++, body: body.body, user: { login: 'github-actions[bot]', type: 'Bot' } };
            state.comments.push(c);
            return response(c, 201);
          }
        }
        const m = u.pathname.match(/\/issues\/comments\/(\d+)$/);
        if (m && call.method === 'PATCH') {
          const c = state.comments.find(x => x.id === Number(m[1]));
          c.body = body.body;
          return response(c);
        }
      }
      if (u.hostname === 'dgpproduction.blob.core.windows.net') return response(state.exported);
      throw new Error('Unexpected request: ' + u.hostname + u.pathname);
    };
    const code = await run(env, fetchImpl, line => state.logs.push(String(line)), { sleep: async () => {} });
    const outputs = {};
    const lines = fs.readFileSync(env.GITHUB_OUTPUT, 'utf8').split('\n');
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^([^<]+)<<(.+)$/);
      if (!m) continue;
      const values = [];
      while (++i < lines.length && lines[i] !== m[2]) values.push(lines[i]);
      outputs[m[1]] = values.join('\n');
    }
    return {
      code, outputs,
      summary: fs.existsSync(env.GITHUB_STEP_SUMMARY) ? fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8') : '',
      sarif: outputs['sarif-path'] ? JSON.parse(fs.readFileSync(outputs['sarif-path'], 'utf8')) : null,
      report: outputs['report-path'] ? fs.readFileSync(outputs['report-path'], 'utf8') : ''
    };
  };
  state.env = env;
  state.workspace = workspace;
  return state;
}
const orbitech = s => s.calls.filter(c => c.url.startsWith('https://api.orbitechllc.com/'));
const checks = s => orbitech(s).filter(c => !c.url.endsWith('/v1/trial/github'));

test('free trial exchanges GitHub OIDC token and masks all credentials', async t => {
  const s = setup(t);
  const r = await s.execute();
  assert.equal(r.code, 0, s.logs.join('\n'));
  const oidc = s.calls.find(c => c.url.startsWith('https://token.actions.example.test'));
  assert.equal(new URL(oidc.url).searchParams.get('audience'), 'https://api.orbitechllc.com');
  assert.equal(new URL(oidc.url).searchParams.get('api-version'), '2.0');
  assert.equal(oidc.headers.Authorization, 'Bearer ' + OIDC_REQUEST);
  const trial = s.calls.find(c => c.url.endsWith('/v1/trial/github'));
  assert.equal(trial.method, 'POST');
  assert.equal(trial.headers.Authorization, 'Bearer ' + OIDC);
  assert.equal(trial.init.redirect, 'error');
  assert.equal(checks(s).length, 1);
  assert.equal(checks(s)[0].headers['X-API-Key'], TRIAL);
  for (const secret of [TRIAL, GH, OIDC, OIDC_REQUEST]) assert.ok(s.logs.includes('::add-mask::' + secret), secret);
  const visible = [s.logs.filter(l => !l.startsWith('::add-mask::')).join('\n'), r.summary, r.report, JSON.stringify(r.sarif)].join('\n');
  for (const secret of [TRIAL, GH, OIDC, OIDC_REQUEST, 'signed-private-download']) assert.ok(!visible.includes(secret), secret);
  for (const c of orbitech(s)) {
    const sent = JSON.stringify([c.headers, c.body]);
    assert.ok(!sent.includes(GH));
    assert.ok(!sent.includes(OIDC_REQUEST));
  }
  assert.ok(r.summary.includes(BUY));
  assert.equal((r.summary.match(/please consider giving/g) || []).length, 1);
});

test('paid key bypasses trial and an invalid paid key does not fall back', async t => {
  const s = setup(t, { 'api-key': PAID });
  s.override = c => c.url.startsWith('https://api.orbitechllc.com/') ? response({}, 401) : null;
  const r = await s.execute();
  assert.equal(r.code, 1);
  assert.equal(s.calls.filter(c => c.url.includes('/trial/') || c.url.includes('token.actions')).length, 0);
  assert.equal(checks(s)[0].headers['X-API-Key'], PAID);
  assert.ok(r.summary.includes('HTTP 401'));
});

test('trial errors explain the problem and include the attributed purchase link', async t => {
  for (const [status, error, pattern] of [
    [402, 'trial_exhausted', /free trial checks.*used up/i],
    [429, 'trial_daily_cap', /temporarily unavailable/i],
    [401, 'invalid_token', /could not verify/i],
    [404, 'not_found', /currently unavailable/i],
    [500, 'error', /currently unavailable/i]
  ]) {
    const s = setup(t);
    s.override = c => c.url.endsWith('/v1/trial/github') ? response({ error }, status) : null;
    const r = await s.execute();
    assert.equal(r.code, 1);
    const errors = s.logs.filter(l => l.startsWith('::error')).join('\n');
    assert.match(errors, pattern);
    assert.ok(errors.includes(BUY));
    assert.equal(checks(s).length, 0);
  }
});

test('missing OIDC and malformed or expired trial responses fail safely', async t => {
  const missing = setup(t, {}, { ACTIONS_ID_TOKEN_REQUEST_URL: '', ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' });
  assert.equal((await missing.execute()).code, 1);
  assert.match(missing.logs.join('\n'), /id-token: write/);

  for (const data of [
    {}, { api_key: 12 }, { api_key: 'bad\nkey', expires_at: '2099-01-01' },
    { api_key: TRIAL, expires_at: '2000-01-01' }, { api_key: TRIAL, expires_at: 'invalid' }
  ]) {
    const s = setup(t);
    s.override = c => c.url.endsWith('/v1/trial/github') ? response(data) : null;
    assert.equal((await s.execute()).code, 1);
    assert.equal(checks(s).length, 0);
  }
});

test('a trial exhausted during analysis reports a purchase link', async t => {
  const s = setup(t);
  s.override = c => /\/(audit|assess)$/.test(c.url) ? response({ error: 'trial_exhausted' }, 402) : null;
  assert.equal((await s.execute()).code, 1);
  assert.ok(s.logs.some(l => l.startsWith('::error') && l.includes('free trial checks have been used up') && l.includes(BUY)));
});

test('SARIF, annotations and summary reflect findings without extra write permissions', async t => {
  const s = setup(t);
  s.sbom.licenses = { findings: [{ componentName: 'lodash', componentVersion: '4.17.21', status: 'FAIL', normalizedExpression: 'GPL-3.0', reason: 'License denied by policy' }] };
  const r = await s.execute();
  assert.equal(r.code, 0, s.logs.join('\n'));
  assert.equal(r.sarif.version, '2.1.0');
  assert.equal(r.sarif.runs.length, 1);
  const runData = r.sarif.runs[0];
  assert.ok(runData.results.length >= 2);
  for (const result of runData.results) {
    assert.equal(runData.runs, undefined);
    assert.equal(runData.tool.driver.rules[result.ruleIndex].id, result.ruleId);
    assert.ok(result.message.text);
    assert.ok(result.partialFingerprints['orbitech/v1']);
    const loc = result.locations[0].physicalLocation;
    assert.equal(loc.artifactLocation.uri, DOMAIN_ONLY ? 'README.md' : 'package-lock.json');
    assert.ok(loc.region.startLine >= 1);
  }
  const annotations = s.logs.filter(l => /^::(warning|error|notice) /.test(l));
  assert.ok(annotations.length >= 2);
  assert.equal(s.calls.filter(c => c.url.includes('api.github.com') && c.method !== 'GET').length, 0);
  assert.equal(s.comments.length, 0);
});

test('optional SARIF upload sends compressed valid SARIF for the current commit', async t => {
  const s = setup(t, { 'upload-sarif': 'true', 'report-location': 'README.md' });
  const first = await s.execute();
  const second = await s.execute();
  assert.equal(first.code, 0, s.logs.join('\n'));
  const uploads = s.calls.filter(c => c.url.endsWith('/code-scanning/sarifs'));
  assert.equal(uploads.length, 2);
  const p = uploads[0].body;
  assert.equal(p.commit_sha, 'a'.repeat(40));
  assert.equal(p.ref, 'refs/pull/7/merge');
  assert.deepEqual(JSON.parse(zlib.gunzipSync(Buffer.from(p.sarif, 'base64')).toString()), first.sarif);
  assert.equal(first.sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'README.md');
  assert.equal(first.outputs['sarif-upload-id'], 'upload-123');
  assert.equal(first.sarif.runs[0].automationDetails.id, second.sarif.runs[0].automationDetails.id);
});

test('clean results produce an empty SARIF run so previous alerts can close', async t => {
  const s = setup(t, { 'upload-sarif': 'true' });
  s.sbom = { verdict: 'PASS', cves: { vulnerabilities: [] }, ntia: { score: 100, verdict: 'PASS' } };
  s.domain = { ...s.domain, remediations: [] };
  const r = await s.execute();
  assert.equal(r.code, 0);
  assert.deepEqual(r.sarif.runs[0].results, []);
  assert.equal(s.calls.filter(c => c.url.endsWith('/code-scanning/sarifs')).length, 1);
});

test('untrusted content cannot inject annotations, Markdown mentions, or HTML', async t => {
  const s = setup(t, { 'pr-comment': 'true' });
  const evil = '<script>alert(1)<\/script>\n::error::injected\r\n##[error]x | [click](javascript:alert(1)) @everyone #123 https://evil.test ' + TRIAL;
  s.sbom.cves.vulnerabilities[0].summary = evil;
  s.sbom.cves.vulnerabilities[0].componentName = evil;
  s.sbom.cves.vulnerabilities[0].id = evil;
  s.domain.remediations[0].issue = evil;
  s.domain.remediations[0].recommendation = evil;
  s.domain.domain = evil;
  const r = await s.execute();
  assert.equal(r.code, 0, s.logs.filter(l => !l.startsWith('::add-mask')).join('\n'));
  for (const line of s.logs) assert.ok(!/[\r\n]/.test(line));
  assert.ok(!s.logs.some(l => l.startsWith('::error::injected')));
  for (const text of [r.summary, s.comments[0].body]) {
    assert.ok(!text.includes('<script>'));
    assert.ok(!text.includes('@everyone'));
    assert.ok(!text.includes('https://evil.test'));
    assert.ok(!text.includes('#123'));
    assert.ok(!text.includes('[click]'));
    assert.ok(!text.includes(TRIAL));
  }
  assert.ok(!JSON.stringify(r.sarif).includes(TRIAL));
  assert.ok(!r.report.includes(TRIAL));
});

test('limits the number of annotations on large reports', async t => {
  const s = setup(t, DOMAIN_ONLY ? {} : { 'fail-on': 'critical' });
  s.sbom.cves.vulnerabilities = Array.from({ length: 100 }, (_, i) => ({
    ...fixtures.sbom.cves.vulnerabilities[0], id: 'VULN-' + i, severity: i % 2 ? 'critical' : 'high'
  }));
  s.domain.remediations = Array.from({ length: 100 }, (_, i) => ({ id: 'D-' + i, severity: 'HIGH', issue: 'Issue ' + i }));
  const r = await s.execute();
  assert.equal(r.code, DOMAIN_ONLY ? 0 : 1);
  assert.equal(r.sarif.runs[0].results.length >= 100, true);
  for (const level of ['warning', 'error', 'notice']) {
    assert.ok(s.logs.filter(l => l.startsWith('::' + level + ' ')).length <= 10);
  }
});

test('pull request comments update one owned comment across paginated results', async t => {
  const s = setup(t, { 'pr-comment': 'true' });
  const marker = '<!-- orbitech-' + (DOMAIN_ONLY ? 'domain' : 'sbom') + '-comment-default -->';
  s.comments.push({ id: 1, body: marker + '\nForged comment', user: { login: 'attacker', type: 'User' } });
  for (let i = 0; i < 110; i++) s.comments.push({ id: 1000 + i, body: 'Other comment', user: { login: 'someone', type: 'User' } });
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.comments.length, 112);
  assert.ok(s.comments[111].body.startsWith(marker));
  s.sbom.verdict = 'WARN';
  s.domain.overallScore = 80;
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.comments.length, 112);
  assert.equal(s.comments[0].body, marker + '\nForged comment');
  assert.equal(s.calls.filter(c => c.method === 'PATCH').length, 1);
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.calls.filter(c => c.method === 'PATCH').length, 1);

  s.env['INPUT_COMMENT-ID'] = 'second';
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.comments.length, 113);
});

test('custom GitHub token updates only its own comment', async t => {
  const s = setup(t, { 'pr-comment': 'true' });
  s.override = c => {
    if (c.url === 'https://api.github.com/user') return response({ login: 'custom-bot' });
    if (c.method === 'POST' && c.url.endsWith('/issues/7/comments')) {
      const comment = { id: 55, body: c.body.body, user: { login: 'custom-bot', type: 'User' } };
      s.comments.push(comment);
      return response(comment, 201);
    }
    return null;
  };
  await s.execute();
  s.domain.overallScore = 90;
  s.sbom.verdict = 'WARN';
  await s.execute();
  assert.equal(s.comments.length, 1);
  assert.equal(s.calls.filter(c => c.method === 'PATCH').length, 1);
});

test('non-pull-request events skip comments', async t => {
  const s = setup(t, { 'pr-comment': 'true' }, { GITHUB_EVENT_NAME: 'push' });
  assert.equal((await s.execute()).code, 0);
  assert.equal(s.calls.filter(c => c.url.includes('/comments')).length, 0);
});

test('permission failures in optional reporting warn and preserve results', async t => {
  const s = setup(t, { 'pr-comment': 'true', 'upload-sarif': 'true' });
  s.override = c => c.url.includes('/code-scanning/') || c.url.includes('/issues/') ? response({}, 403) : null;
  const r = await s.execute();
  assert.equal(r.code, 0);
  assert.ok(r.sarif);
  assert.match(r.summary, /Could not upload SARIF/);
  assert.match(r.summary, /Could not write the pull request comment/);
});

test('invalid reporting inputs fail before any network request', async t => {
  for (const input of [
    { 'pr-comment': 'yes' }, { 'upload-sarif': '1' },
    { 'report-location': '../outside' }, { 'report-location': '/etc/passwd' },
    { 'pr-comment': 'true', 'comment-id': '--><script>' }
  ]) {
    const s = setup(t, input);
    assert.equal((await s.execute()).code, 1, JSON.stringify(input));
    assert.equal(s.calls.length, 0);
  }
});

if (!DOMAIN_ONLY) {
  test('automatic SBOM polls GitHub and sends only dependency information to Orbitech', async t => {
    const s = setup(t);
    const r = await s.execute();
    assert.equal(r.code, 0);
    assert.equal(s.polls, 2);
    const gh = s.calls.filter(c => c.url.startsWith('https://api.github.com'));
    assert.ok(gh.every(c => c.headers.Authorization === 'Bearer ' + GH));
    const download = s.calls.find(c => c.url.includes('dgpproduction.blob'));
    assert.equal(download.headers.Authorization, undefined);
    const sent = JSON.parse(checks(s)[0].body.sbom);
    assert.equal(sent.spdxVersion, 'SPDX-2.3');
    assert.equal(sent.packages[0].name, 'lodash');
    assert.equal(sent.packages[0].copyrightText, undefined);
    assert.deepEqual(sent.relationships, EXPORT.relationships);
    assert.match(s.logs.join('\n'), /Sending the SPDX dependency report/);
    assert.equal(r.sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine, 2);
  });

  test('explicit SBOM takes precedence and legacy domain-only runs send no SBOM', async t => {
    const explicit = setup(t, { 'sbom-path': 'sbom.json', 'license-policy': 'permissive-only' });
    assert.equal((await explicit.execute()).code, 0);
    assert.equal(explicit.calls.filter(c => c.url.includes('dependency-graph')).length, 0);
    assert.deepEqual(checks(explicit)[0].body.policy, { preset: 'permissive-only' });

    const legacy = setup(t, { domain: 'example.com', 'api-key': PAID });
    assert.equal((await legacy.execute()).code, 0);
    assert.deepEqual(checks(legacy).map(c => c.url), ['https://api.orbitechllc.com/v1/domain-posture/assess']);

    const both = setup(t, { domain: 'example.com', 'auto-sbom': 'true' });
    const r = await both.execute();
    assert.equal(r.code, 0);
    assert.equal(checks(both).length, 2);
    assert.equal(r.sarif.runs.length, 2);
  });

  test('disabled dependency graph, rate limits and timeouts give clear errors without using credits', async t => {
    for (const [status, headers, pattern] of [
      [404, {}, /dependency graph may be disabled/i],
      [403, {}, /contents: read/],
      [403, { 'x-ratelimit-remaining': '0' }, /rate limit/i],
      [429, {}, /rate limit/i],
      [500, {}, /HTTP 500/]
    ]) {
      const s = setup(t);
      s.override = c => c.url.includes('generate-report') ? response({}, status, headers) : null;
      assert.equal((await s.execute()).code, 1);
      assert.match(s.logs.join('\n'), pattern);
      assert.equal(orbitech(s).length, 0);
    }
    const timeout = setup(t);
    timeout.override = c => c.url.includes('fetch-report') ? response(undefined, 202) : null;
    assert.equal((await timeout.execute()).code, 1);
    assert.match(timeout.logs.join('\n'), /did not finish exporting/);
    assert.equal(orbitech(timeout).length, 0);
  });

  test('rejects unsafe export URLs, malformed exports and empty dependency graphs', async t => {
    const cases = [
      c => c.url.includes('generate-report') ? response({ sbom_url: 'https://evil.test/steal' }, 201) : null,
      c => c.url.includes('fetch-report') ? new Response(null, { status: 302, headers: { location: 'http://evil.test/file' } }) : null,
      c => c.url.includes('fetch-report') ? new Response(null, { status: 302, headers: { location: 'https://127.0.0.1/file' } }) : null,
      c => c.url.includes('fetch-report') ? new Response('not json', { status: 200 }) : null,
      c => c.url.includes('fetch-report') ? response({ spdxVersion: 'SPDX-2.3', packages: [] }) : null,
      c => c.url.includes('fetch-report') ? response({ spdxVersion: 'SPDX-2.3', packages: [EXPORT.packages[1]] }) : null,
      c => c.url.includes('fetch-report') ? new Response('{}', { status: 200, headers: { 'content-length': String(30 * 1024 * 1024) } }) : null
    ];
    for (const handler of cases) {
      const s = setup(t);
      s.override = handler;
      assert.equal((await s.execute()).code, 1);
      assert.equal(orbitech(s).length, 0);
      assert.ok(!s.calls.some(c => c.url.includes('evil.test') || c.url.includes('127.0.0.1')));
    }
    const noToken = setup(t, { 'github-token': '' });
    assert.equal((await noToken.execute()).code, 1);
    assert.equal(noToken.calls.length, 0);
  });

  test('incomplete combined run does not replace previous code scanning results', async t => {
    const s = setup(t, { domain: 'example.com', 'sbom-path': 'sbom.json', 'upload-sarif': 'true' });
    s.override = c => c.url.endsWith('/sbom-shield/audit') ? response({}, 500) : null;
    const r = await s.execute();
    assert.equal(r.code, 1);
    assert.equal(s.calls.filter(c => c.url.endsWith('/code-scanning/sarifs')).length, 0);
  });
} else {
  test('domain action validates input and applies score threshold', async t => {
    for (const input of [
      { domain: '' }, { domain: 'https://example.com' }, { domain: 'example.com/path' },
      { domain: '-bad.example.com' }, { domain: 'example.com', 'domain-min-score': '101' },
      { domain: 'example.com', 'domain-min-score': 'NaN' }
    ]) {
      const s = setup(t, input);
      assert.equal((await s.execute()).code, 1, JSON.stringify(input));
      assert.equal(s.calls.length, 0);
    }
    for (const [minimum, expected] of [['', 0], ['54', 0], ['55', 1]]) {
      const s = setup(t, { domain: 'example.com', 'domain-min-score': minimum });
      const r = await s.execute();
      assert.equal(r.code, expected);
      assert.equal(r.outputs['domain-score'], '54');
      assert.equal(s.calls.filter(c => c.url.includes('dependency-graph')).length, 0);
    }
  });

  test('domain action handles malformed API responses', async t => {
    for (const make of [() => new Response('not json'), () => response({}), () => response({ overallScore: 'bad' })]) {
      const s = setup(t);
      s.override = c => c.url.endsWith('/assess') ? make() : null;
      assert.equal((await s.execute()).code, 1);
    }
  });
}

test('updates trial output from the API remaining-check header', async t => {
  const s = setup(t);
  s.override = c => {
    if (c.url.endsWith('/sbom-shield/audit')) return response(s.sbom, 200, {'X-Orbitech-Trial-Remaining':'24'});
    if (c.url.endsWith('/domain-posture/assess')) return response(s.domain, 200, {'X-Orbitech-Trial-Remaining':'24'});
    return null;
  };
  const r = await s.execute();
  assert.equal(r.code, 0);
  assert.equal(r.outputs['trial-remaining'], '24');
});

if (!DOMAIN_ONLY) {
  test('rejects oversized trial SBOM before requesting a trial', async t => {
    const s = setup(t, {'sbom-path':'sbom.json'});
    fs.writeFileSync(path.join(s.workspace,'sbom.json'), JSON.stringify({bomFormat:'CycloneDX', padding:'x'.repeat(2000000)}));
    assert.equal((await s.execute()).code, 1);
    assert.equal(s.calls.length, 0);
    assert.match(s.logs.join('\n'), /up to 2 MB/);
  });
}
