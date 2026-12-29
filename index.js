'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const MODE = 'domain';
const BASE = 'https://api.orbitechllc.com';
const VERSION = MODE === 'sbom' ? '1.1.0' : '1.0.0';
const PRODUCT = MODE === 'sbom' ? 'sbom-shield' : 'domain-posture';
const SOURCE = MODE === 'sbom' ? 'gh-sbom' : 'gh-domain';
const REPO = MODE === 'sbom' ? 'github-action-orbitech-compliance' : 'github-action-orbitech-domain-security';
const BUY = BASE + '/buy/' + PRODUCT + '/starter?src=' + SOURCE;
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const NL = String.fromCharCode(10);
const MAX_SBOM_BYTES = 25 * 1024 * 1024;

function escapeCommand(value) {
  return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
const escapeProperty = value => escapeCommand(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = v => v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
const arr = v => Array.isArray(v) ? v : [];
const sleepDefault = ms => new Promise(resolve => setTimeout(resolve, ms));

async function limitedText(response, limit) {
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > limit) throw new Error('The exported SBOM is too large. Supply a smaller SBOM with sbom-path.');
  if (!response.body) return '';
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > limit) throw new Error('The exported SBOM is too large. Supply a smaller SBOM with sbom-path.');
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function run(env = process.env, fetchImpl = globalThis.fetch, log = console.log, options = {}) {
  const sleep = options.sleep || sleepDefault;
  const secrets = new Set();
  let redactValues = [];
  function addSecret(value) {
    const raw = str(value);
    for (const s of [raw, raw.trim(), ...raw.split(/\r?\n/)].filter(Boolean)) {
      let encoded = s;
      try { encoded = encodeURIComponent(s); } catch {}
      for (const v of [s, encoded, JSON.stringify(s).slice(1, -1)]) {
        if (v && !secrets.has(v)) {
          secrets.add(v);
          log('::add-mask::' + escapeCommand(v));
        }
      }
    }
    redactValues = [...secrets].sort((a, b) => b.length - a.length);
  }
  let key = str(env['INPUT_API-KEY'] ?? env.INPUT_API_KEY ?? '');
  addSecret(key);
  key = key.trim();

  const redact = value => {
    let s = String(value);
    for (const secret of redactValues) s = s.split(secret).join('[REDACTED]');
    return s;
  };
  const scrub = value => {
    if (typeof value === 'string') return redact(value);
    if (Array.isArray(value)) return value.map(scrub);
    if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [redact(k), scrub(v)]));
    return value;
  };
  const plain = value => redact(str(value)).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, ' ');
  const say = (level, message) => {
    const token = crypto.randomUUID();
    log('::stop-commands::' + token);
    log((level ? '[' + level + '] ' : '') + plain(message));
    log('::' + token + '::');
  };
  const countsAnnotations = { warning: 0, error: 0, notice: 0 };
  const annotate = (level, message, file, line = 1, title = 'Orbitech') => {
    if (countsAnnotations[level] >= 10) return;
    countsAnnotations[level]++;
    const props = ['title=' + escapeProperty(title)];
    if (file) props.push('file=' + escapeProperty(file), 'line=' + line);
    const text = plain(message).slice(0, 1000).replace(/##\[/g, '# #[ ');
    log('::' + level + ' ' + props.join(',') + '::' + escapeCommand(text));
  };
  const get = (name, fallback = '') => String(env['INPUT_' + name.toUpperCase()] ?? fallback).trim();
  const set = (name, value) => {
    if (!env.GITHUB_OUTPUT) return;
    const delimiter = 'orbitech_' + crypto.randomUUID();
    fs.appendFileSync(env.GITHUB_OUTPUT, [name + '<<' + delimiter, redact(value ?? ''), delimiter, ''].join(NL));
  };
  const reportSections = [];
  const appendSummary = lines => { reportSections.push(lines.join(NL)); };
  const cell = value => {
    let out = '';
    const s = plain(value).slice(0, 500);
    for (const c of s) {
      // Keep only characters that cannot create Markdown, HTML, mentions, or links.
      if (/[A-Za-z0-9 ,+-]/.test(c)) out += c;
      else if (c === '.') out += '.';
      else out += '&#' + c.codePointAt(0) + ';';
    }
    // Prevent bare-domain and email autolinking.
    return out.replace(/\.(?=[A-Za-z])/g, '&#46;');
  };
  const row = values => '| ' + values.map(cell).join(' | ') + ' |';

  const tokenInput = env['INPUT_GITHUB-TOKEN'];
  const githubToken = str(tokenInput !== undefined ? tokenInput : (env.GITHUB_TOKEN || '')).trim();
  addSecret(githubToken);
  addSecret(env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || '');

  const reports = {};
  const failures = [];
  const errors = [];
  const publishingWarnings = [];
  let trial = false;
  let sbomFile = '';
  let annotationFile = '';
  let auto = false;
  let doSbom = false;
  let domain = '';

  const warnPublishing = message => {
    publishingWarnings.push(message);
    say('warning', message);
  };

  function httpsUrl(value, label) {
    let u;
    try { u = new URL(value); } catch { throw new Error(label + ' is not a valid URL.'); }
    if (u.protocol !== 'https:' || u.username || u.password) throw new Error(label + ' must be an HTTPS URL.');
    return u;
  }

  async function request(url, init, label) {
    try {
      return await fetchImpl(String(url), { redirect: 'error', signal: AbortSignal.timeout(60000), ...init });
    } catch (e) {
      throw new Error(label + ': request failed or timed out (' + (e && e.name ? e.name : 'Error') + ').');
    }
  }
  async function json(response, label) {
    let data;
    try { data = await response.json(); }
    catch { throw new Error(label + ': API returned an invalid JSON response.'); }
    if (!isObject(data)) throw new Error(label + ': API returned an unexpected response.');
    return data;
  }

  function githubContext() {
    const repo = String(env.GITHUB_REPOSITORY || '');
    const parts = repo.split('/');
    if (parts.length !== 2 || parts.some(p => !/^[A-Za-z0-9_.-]+$/.test(p) || p === '.' || p === '..')) {
      throw new Error('A GitHub repository context is required. Run this action in GitHub Actions' +
        (MODE === 'sbom' ? ' or provide sbom-path.' : '.'));
    }
    const base = httpsUrl(env.GITHUB_API_URL || 'https://api.github.com', 'GitHub API URL').href.replace(/\/+$/, '');
    return { repo, base, url: base + '/repos/' + parts.map(encodeURIComponent).join('/') };
  }
  async function github(url, method = 'GET', body, extra = {}) {
    const headers = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2026-03-10',
      'User-Agent': 'orbitech-github-action/' + VERSION
    };
    if (githubToken) headers.Authorization = 'Bearer ' + githubToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return request(url, {
      method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), ...extra
    }, 'GitHub');
  }
  function checkGitHubError(response, action) {
    const status = response.status;
    if (status === 429 || (status === 403 && (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')))) {
      throw new Error('GitHub rate limit reached while trying to ' + action + ' (HTTP ' + status + '). Try again later' +
        (MODE === 'sbom' ? ', or provide an existing SBOM with sbom-path.' : '.'));
    }
  }

  async function exportSbom() {
    const gh = githubContext();
    if (!githubToken) {
      throw new Error('Automatic SBOM export needs the workflow GitHub token. Set github-token to the workflow token and grant contents: read, or provide sbom-path.');
    }
    const exportedError = (response) => {
      checkGitHubError(response, 'export the repository SBOM');
      if ([403, 404, 410].includes(response.status)) {
        throw new Error('GitHub could not export the dependency graph SBOM (HTTP ' + response.status +
          '). The dependency graph may be disabled, or github-token may lack access. Enable Dependency graph in the repository Settings under Advanced Security (or Code security), grant contents: read to the workflow, and run again. Alternatively, set sbom-path to a CycloneDX or SPDX JSON file.');
      }
      throw new Error('GitHub SBOM export returned HTTP ' + response.status + '. Try again later or provide sbom-path.');
    };
    const start = await github(gh.url + '/dependency-graph/sbom/generate-report');
    if (![200, 201, 202].includes(start.status)) exportedError(start);
    const started = await json(start, 'GitHub SBOM export');
    let data = null;
    if (typeof started.spdxVersion === 'string' || isObject(started.sbom)) {
      data = started;
    } else {
      if (typeof started.sbom_url !== 'string') throw new Error('GitHub SBOM export returned an unexpected response. Provide sbom-path as an alternative.');
      const expected = new URL(gh.url + '/dependency-graph/sbom/fetch-report/');
      const returned = httpsUrl(started.sbom_url, 'GitHub SBOM report URL');
      const suffix = returned.pathname.toLowerCase().startsWith(expected.pathname.toLowerCase())
        ? returned.pathname.slice(expected.pathname.length) : '';
      if (returned.origin !== expected.origin || !/^[A-Za-z0-9_-]+$/.test(suffix) || returned.search || returned.hash) {
        throw new Error('GitHub SBOM export returned an unexpected report URL.');
      }
      const pollUrl = expected.href + suffix;
      for (let attempt = 0; attempt < 30; attempt++) {
        const r = await github(pollUrl, 'GET', undefined, { redirect: 'manual' });
        if (r.status === 202) {
          await sleep(attempt < 5 ? 1000 : attempt < 15 ? 2000 : 4000);
          continue;
        }
        if ([301, 302, 303, 307, 308].includes(r.status)) {
          const location = r.headers.get('location');
          if (!location) throw new Error('GitHub SBOM export returned a redirect without a download URL.');
          let download;
          try { download = httpsUrl(new URL(location, pollUrl).href, 'GitHub SBOM download URL'); }
          catch { throw new Error('GitHub SBOM export returned an unsafe download URL.'); }
          const host = download.hostname.toLowerCase();
          const allowed = host.includes('.') && !host.startsWith('[') &&
            !/^[0-9.]+$/.test(host) && !host.endsWith('.localhost') &&
            !host.endsWith('.local') && !host.endsWith('.internal') &&
            (!download.port || download.port === '443');
          if (!allowed) {
            throw new Error('GitHub SBOM export returned an unsafe download URL.');
          }
          addSecret(download.href);
          // The temporary download URL is signed. Do not forward the GitHub token.
          const d = await request(download.href, { method: 'GET', headers: { 'User-Agent': 'orbitech-github-action/' + VERSION } }, 'GitHub SBOM download');
          if (!d.ok) throw new Error('GitHub SBOM download returned HTTP ' + d.status + '. Try again later or provide sbom-path.');
          let content;
          try { content = await limitedText(d, MAX_SBOM_BYTES); }
          catch (e) { throw new Error(e.message && e.message.startsWith('The exported') ? e.message : 'GitHub SBOM download failed.'); }
          try { data = JSON.parse(content.replace(/^\uFEFF/, '')); }
          catch { throw new Error('GitHub SBOM download did not contain valid JSON.'); }
          break;
        }
        if (r.status === 200) {
          let content;
          try { content = await limitedText(r, MAX_SBOM_BYTES); }
          catch { throw new Error('GitHub SBOM could not be read or is too large. Provide a smaller SBOM with sbom-path.'); }
          try { data = JSON.parse(content); }
          catch { throw new Error('GitHub SBOM export did not contain valid JSON.'); }
          break;
        }
        exportedError(r);
      }
      if (data === null) throw new Error('GitHub did not finish exporting the SBOM in time. Try again later or provide sbom-path.');
    }
    const sbom = isObject(data) && isObject(data.sbom) ? data.sbom : data;
    if (!isObject(sbom) || typeof sbom.spdxVersion !== 'string' || !Array.isArray(sbom.packages)) {
      throw new Error('GitHub exported an unexpected SBOM. Provide a CycloneDX or SPDX JSON file with sbom-path.');
    }
    const dependencies = sbom.packages.filter(p => isObject(p) &&
      !(p.SPDXID === 'SPDXRef-Repository') &&
      !arr(p.externalRefs).some(r => isObject(r) && typeof r.referenceLocator === 'string' && r.referenceLocator.startsWith('pkg:github/')));
    if (!dependencies.length) {
      throw new Error('GitHub dependency graph returned no dependencies. Check that Dependency graph is enabled in repository Settings and that the default branch contains a supported dependency manifest or lock file. Alternatively, provide sbom-path.');
    }
    // Minimize unrelated metadata exported by GitHub while retaining fields used by the audit.
    const pick = (obj, fields) => Object.fromEntries(fields.filter(f => obj[f] !== undefined).map(f => [f, obj[f]]));
    const minimized = pick(sbom, ['spdxVersion', 'dataLicense', 'SPDXID', 'name', 'documentNamespace', 'creationInfo', 'documentDescribes']);
    minimized.packages = sbom.packages.filter(isObject).map(p => pick(p, [
      'name', 'SPDXID', 'versionInfo', 'downloadLocation', 'filesAnalyzed', 'supplier', 'originator',
      'licenseConcluded', 'licenseDeclared', 'externalRefs', 'checksums'
    ]));
    if (Array.isArray(sbom.relationships)) minimized.relationships = sbom.relationships;
    return JSON.stringify(minimized);
  }

  async function getTrial() {
    const oidcUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
    const oidcRequest = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    if (!oidcUrl || !oidcRequest) {
      throw new Error('The free trial needs GitHub OIDC. Add permissions id-token: write to the workflow or job, or set api-key to a paid Orbitech key. Forked pull requests cannot use the free trial. Buy credits: ' + BUY);
    }
    const u = httpsUrl(oidcUrl, 'GitHub OIDC URL');
    u.searchParams.set('audience', BASE);
    const r = await request(u.href, {
      method: 'GET',
      headers: { Authorization: 'Bearer ' + oidcRequest, Accept: 'application/json' }
    }, 'GitHub OIDC');
    if (!r.ok) throw new Error('Could not obtain a GitHub OIDC token (HTTP ' + r.status + '). Check id-token: write permission or use a paid api-key. Buy credits: ' + BUY);
    const id = await json(r, 'GitHub OIDC');
    if (typeof id.value !== 'string' || !id.value || /[\r\n]/.test(id.value)) {
      throw new Error('GitHub OIDC returned an invalid token. Buy credits: ' + BUY);
    }
    addSecret(id.value);
    const response = await request(BASE + '/v1/trial/github', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + id.value, 'Content-Type': 'application/json', 'User-Agent': 'orbitech-' + SOURCE + '/' + VERSION },
      redirect: 'error',
      signal: AbortSignal.timeout(60000)
    }, 'Orbitech free trial');
    if (!response.ok) {
      if (response.status === 402) throw new Error('The free trial checks for this GitHub owner have been used up. Buy credits: ' + BUY);
      if (response.status === 429) throw new Error('The free trial is temporarily unavailable because a trial limit was reached. Try again later, or buy credits: ' + BUY);
      if (response.status === 401) throw new Error('Orbitech could not verify this workflow GitHub OIDC token. Re-run the workflow with id-token: write, or use a paid api-key. Buy credits: ' + BUY);
      throw new Error('The free trial is currently unavailable (HTTP ' + response.status + '). Try again later, or buy credits: ' + BUY);
    }
    const data = await json(response, 'Orbitech free trial');
    if (typeof data.api_key === 'string') addSecret(data.api_key);
    if (typeof data.api_key !== 'string' || !data.api_key.trim() || /[\r\n]/.test(data.api_key)) {
      throw new Error('Orbitech free trial returned an invalid API key. Buy credits: ' + BUY);
    }
    const expires = typeof data.expires_at === 'number'
      ? (data.expires_at < 1e12 ? data.expires_at * 1000 : data.expires_at)
      : Date.parse(data.expires_at);
    if (!Number.isFinite(expires) || expires <= Date.now()) {
      throw new Error('Orbitech free trial returned an expired or invalid key. Re-run the workflow or buy credits: ' + BUY);
    }
    key = data.api_key.trim();
    trial = true;
    set('trial-remaining', Number.isFinite(data.trial_remaining) ? Math.max(0, data.trial_remaining) : '');
    say('', 'Using the Orbitech free trial. ' +
      (Number.isSafeInteger(data.trial_remaining) ? data.trial_remaining + ' free check(s) remained when this temporary key was issued. ' : '') +
      'Buy credits: ' + BUY);
  }

  async function call(service, endpoint, body) {
    const serialized = JSON.stringify(body);
    if (trial && Buffer.byteLength(serialized) > 2000000) {
      throw new Error(service + ': the free trial accepts requests up to 2 MB. Provide a smaller SBOM with sbom-path or buy credits: ' + BUY);
    }
    const response = await request(BASE + endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': key, 'User-Agent': 'orbitech-' + SOURCE + '/' + VERSION },
      body: serialized
    }, service);
    if (trial && response.headers) {
      const remaining = response.headers.get('x-orbitech-trial-remaining');
      if (remaining !== null && /^\d+$/.test(remaining)) set('trial-remaining', remaining);
    }
    if (!response.ok) {
      if (trial && response.status === 402) throw new Error(service + ': HTTP 402. The free trial checks have been used up. Buy credits: ' + BUY);
      if (trial && response.status === 429) throw new Error(service + ': HTTP 429. The free trial limit was reached. Try again later or buy credits: ' + BUY);
      if ([401, 402, 403].includes(response.status)) {
        throw new Error(service + ': HTTP ' + response.status + '. Check your API key and credit balance. Buy credits: ' + BUY);
      }
      if (response.status === 413) throw new Error(service + ': HTTP 413. The SBOM is too large for the API.' + (MODE === 'sbom' ? ' Provide a smaller file with sbom-path.' : ''));
      throw new Error(service + ': API returned HTTP ' + response.status + '.');
    }
    return scrub(await json(response, service));
  }

  function workspaceFile(input, label, mustExist = true) {
    const workspace = fs.realpathSync(env.GITHUB_WORKSPACE || process.cwd());
    let file;
    try {
      const resolved = path.resolve(workspace, input);
      file = mustExist ? fs.realpathSync(resolved) : resolved;
    } catch { throw new Error(label === 'sbom-path' ? 'The SBOM file could not be found.' : label + ' could not be found.'); }
    let relative = path.relative(workspace, file);
    if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
      throw new Error(label + ' must point to a file inside the workspace.');
    }
    if (/[\u0000-\u001f\u007f]/.test(relative)) throw new Error(label + ' contains invalid characters.');
    return { file, relative: relative.split(path.sep).join('/') };
  }
  function bool(name, fallback) {
    const v = get(name, fallback).toLowerCase() || fallback;
    if (!['true', 'false'].includes(v)) throw new Error(name + ' must be true or false.');
    return v === 'true';
  }

  let prComment = false;
  let uploadSarif = false;
  try {
    if (/[\r\n]/.test(key)) throw new Error('api-key must be a single line.');
    const sbomPath = MODE === 'sbom' ? get('sbom-path') : '';
    domain = get('domain');
    if (MODE === 'domain' && !domain) throw new Error('domain is required. Provide a bare domain name, such as example.com.');
    const autoInput = MODE === 'sbom' ? (get('auto-sbom', 'auto').toLowerCase() || 'auto') : 'false';
    if (!['auto', 'true', 'false'].includes(autoInput)) throw new Error('auto-sbom must be auto, true, or false.');
    auto = MODE === 'sbom' && !sbomPath && (autoInput === 'true' || (autoInput === 'auto' && !domain));
    doSbom = MODE === 'sbom' && Boolean(sbomPath || auto);
    if (!doSbom && !domain) throw new Error('Provide sbom-path or enable auto-sbom.');

    let failOn = 'none', policy = '', verdict = false;
    if (MODE === 'sbom') {
      failOn = get('fail-on', 'none').toLowerCase() || 'none';
      if (failOn !== 'none' && !SEVERITIES.includes(failOn)) throw new Error('fail-on must be none, critical, high, medium, or low.');
      policy = get('license-policy');
      if (policy && !['strict-commercial', 'enterprise-saas', 'permissive-only'].includes(policy)) {
        throw new Error('license-policy must be strict-commercial, enterprise-saas, or permissive-only.');
      }
      verdict = bool('fail-on-verdict', 'false');
    }
    const minInput = get('domain-min-score');
    let minScore = null;
    if (minInput !== '') {
      minScore = Number(minInput);
      if (!/^\d+(\.\d+)?$/.test(minInput) || !Number.isFinite(minScore) || minScore < 0 || minScore > 100) {
        throw new Error('domain-min-score must be a number from 0 to 100.');
      }
    }
    prComment = bool('pr-comment', 'false');
    if (prComment && get('comment-id') && !/^[A-Za-z0-9_.-]{1,80}$/.test(get('comment-id'))) {
      prComment = false;
      throw new Error('comment-id must contain only letters, numbers, dots, underscores, or hyphens (maximum 80).');
    }
    uploadSarif = bool('upload-sarif', 'false');

    let sbomBody;
    if (sbomPath) {
      const found = workspaceFile(sbomPath, 'sbom-path');
      sbomFile = found.relative;
      let content;
      try {
        if (!fs.statSync(found.file).isFile()) throw new Error('not a file');
        content = fs.readFileSync(found.file, 'utf8');
        if (content.charCodeAt(0) === 0xFEFF) content = content.slice(1);
      } catch { throw new Error('The SBOM file could not be read.'); }
      let parsed;
      try { parsed = JSON.parse(content); }
      catch { throw new Error('The SBOM file must contain valid JSON.'); }
      if (!isObject(parsed) || !(parsed.bomFormat === 'CycloneDX' || typeof parsed.spdxVersion === 'string')) {
        throw new Error('The SBOM file must be a CycloneDX or SPDX JSON document.');
      }
      sbomBody = { sbom: content };
    }
    if (domain) {
      const labels = domain.split('.');
      if (domain.length > 253 || labels.length < 2 ||
          labels.some(l => !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(l))) {
        throw new Error('domain must be a bare domain name, such as example.com.');
      }
    }
    if (!doSbom && MODE === 'sbom' && (failOn !== 'none' || policy || verdict)) {
      throw new Error('SBOM policy and failure settings require sbom-path or auto-sbom.');
    }
    if (!domain && minScore !== null) throw new Error('domain-min-score requires domain.');
    const reportLocation = get('report-location');
    if (reportLocation) {
      if (path.isAbsolute(reportLocation)) throw new Error('report-location must be a relative path inside the workspace.');
      annotationFile = workspaceFile(reportLocation, 'report-location').relative;
    }

    if (auto) {
      try {
        sbomBody = { sbom: await exportSbom() };
      } catch (e) {
        errors.push(e.message);
      }
    }
    if (sbomBody && policy) sbomBody.policy = { preset: policy };

    if (!key && sbomBody && !domain && Buffer.byteLength(JSON.stringify(sbomBody)) > 2000000) {
      throw new Error('The free trial accepts SBOM requests up to 2 MB. Provide a smaller SBOM with sbom-path or buy credits: ' + BUY);
    }
    if (sbomBody || domain) {
      if (!key) await getTrial();
    }

    if (sbomBody) {
      try {
        say('', auto
          ? 'Sending the SPDX dependency report exported from GitHub (repository name, package names, versions, licenses, and dependency relationships) to https://api.orbitechllc.com. Source code and your GitHub token are not sent to Orbitech.'
          : 'Sending the contents of the supplied SBOM file to https://api.orbitechllc.com. Remove secrets and do not send real patient data.');
        const r = await call('SBOMShield', '/v1/sbom-shield/audit', sbomBody);
        if (typeof r.verdict !== 'string' || !isObject(r.cves) || !Array.isArray(r.cves.vulnerabilities) || !isObject(r.ntia)) {
          throw new Error('SBOMShield: API returned an unexpected report.');
        }
        const v = r.cves.vulnerabilities;
        for (const item of v) {
          if (!isObject(item)) throw new Error('SBOMShield: API returned an unexpected vulnerability entry.');
        }
        reports.sbom = r;
        const counts = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
        let unknown = 0;
        for (const item of v) {
          const s = str(item.severity).toLowerCase();
          if (SEVERITIES.includes(s)) counts[s]++;
          else if (s === 'moderate') counts.medium++;
          else unknown++;
        }
        set('sbom-verdict', r.verdict);
        set('sbom-vulnerabilities', v.length);
        set('sbom-critical', counts.critical);
        set('sbom-high', counts.high);
        set('sbom-completeness-score', r.ntia.score);
        say('', 'SBOMShield: ' + r.verdict + '; ' + v.length + ' vulnerabilities (' + counts.critical + ' critical, ' + counts.high + ' high).');

        if (failOn !== 'none') {
          const matching = SEVERITIES.slice(0, SEVERITIES.indexOf(failOn) + 1).reduce((n, s) => n + counts[s], 0);
          if (matching > 0) failures.push('SBOMShield: vulnerability count at or above ' + failOn + ' severity: ' + matching + '.');
        }
        if (verdict && r.verdict.toUpperCase() === 'FAIL') failures.push('SBOMShield returned an overall FAIL verdict.');
        const executive = isObject(r.executiveSummary) ? r.executiveSummary : {};
        const warnings = [
          ...arr(r.cves.warnings), ...arr(r.parseWarnings)
        ].map(w => typeof w === 'string' ? w : JSON.stringify(w));
        if (unknown) warnings.push(unknown + ' vulnerabilities have an unknown severity.');
        for (const w of warnings.slice(0, 20)) say('warning', w);
        const licenses = isObject(r.licenses) ? arr(r.licenses.findings).filter(x => isObject(x) && String(x.status).toUpperCase() === 'FAIL') : [];

        appendSummary([
          '## Orbitech SBOM audit', '',
          '| Verdict | Components | Critical | High | Medium | Low | Completeness | License violations |',
          '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
          row([r.verdict, executive.totalComponents, counts.critical, counts.high, counts.medium, counts.low,
            str(r.ntia.score) + '/' + str(r.ntia.maxScore ?? 100), executive.licenseViolations]), '',
          ...(v.length ? ['| Vulnerability | Severity | Component | Fixed versions |', '| --- | --- | --- | --- |',
            ...v.slice(0, 50).map(x => row([x.id, x.severity, str(x.componentName) + '@' + str(x.componentVersion),
              arr(x.fixedVersions).map(str).join(', ')])), '',
            ...(v.length > 50 ? ['Showing 50 of ' + v.length + ' vulnerabilities. The full list is in the report file.', ''] : [])] : []),
          ...(licenses.length ? ['| Component | License | Issue |', '| --- | --- | --- |',
            ...licenses.slice(0, 20).map(x => row([str(x.componentName) + '@' + str(x.componentVersion), x.normalizedExpression || x.rawExpression, x.reason])), ''] : []),
          ...arr(executive.reasons).slice(0, 20).map(x => '- ' + cell(x)),
          ...warnings.slice(0, 20).map(w => '- Warning: ' + cell(w))
        ]);
      } catch (e) { errors.push(e.message); }
    }

    if (domain) {
      try {
        say('', 'Sending the domain name to https://api.orbitechllc.com for passive DNS, TLS, and HTTP security checks.');
        const r = await call('DomainPosture', '/v1/domain-posture/assess', { domain });
        if (typeof r.overallScore !== 'number' || !Number.isFinite(r.overallScore)) {
          throw new Error('DomainPosture: API returned an unexpected report.');
        }
        reports.domain = r;
        set('domain-score', r.overallScore);
        set('domain-grade', r.grade);
        set('domain-risk', r.riskTier);
        say('', 'DomainPosture: ' + r.overallScore + '/100; grade ' + str(r.grade) + '; risk ' + str(r.riskTier) + '.');
        if (minScore !== null && r.overallScore < minScore) {
          failures.push('DomainPosture score ' + r.overallScore + ' is below the minimum of ' + minScore + '.');
        }
        const pillars = isObject(r.pillars) ? Object.entries(r.pillars).filter(([, p]) => isObject(p)) : [];
        const remedies = arr(r.remediations).filter(isObject);
        appendSummary([
          '## Orbitech domain security check', '',
          '| Domain | Score | Grade | Risk |', '| --- | ---: | --- | --- |',
          row([r.domain || domain, str(r.overallScore) + '/100', r.grade, r.riskTier]), '',
          ...(pillars.length ? ['| Area | Score |', '| --- | ---: |',
            ...pillars.map(([k, p]) => row([p.label || k, str(p.score) + '/' + str(p.maxScore)])), ''] : []),
          ...(remedies.length ? ['| Severity | Issue | Recommendation |', '| --- | --- | --- |',
            ...remedies.slice(0, 50).map(x => row([x.severity, x.issue, x.recommendation])), '',
            ...(remedies.length > 50 ? ['Showing 50 of ' + remedies.length + ' issues. The full list is in the report file.'] : [])] : [])
        ]);
      } catch (e) { errors.push(e.message); }
    }
  } catch (e) {
    errors.push(e.message || 'Orbitech action failed.');
  }

  try {
    if (Object.keys(reports).length) {
      const dir = fs.mkdtempSync(path.join(env.RUNNER_TEMP || os.tmpdir(), 'orbitech-'));
      const report = path.join(dir, 'report.json');
      fs.writeFileSync(report, JSON.stringify(reports, null, 2) + NL, { mode: 0o600 });
      set('report-path', report);

       const firstFile = candidates => {
        for (const c of candidates) {
          try { return workspaceFile(c, 'report-location').relative; } catch {}
        }
        return 'README.md';
      };
      const sbomLocation = annotationFile || sbomFile || firstFile([
        'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'package.json',
        'requirements.txt', 'poetry.lock', 'uv.lock', 'pyproject.toml', 'go.sum', 'go.mod',
        'Cargo.lock', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'Gemfile.lock',
        'composer.lock', 'packages.lock.json', 'README.md', 'README'
      ]);
      const domainLocation = annotationFile || firstFile(['README.md', 'README', 'package.json']);
      const fileCache = new Map();
      const lineFor = (file, needle) => {
        if (!needle) return 1;
        if (!fileCache.has(file)) {
          let lines = [];
          try {
            const f = workspaceFile(file, 'report-location').file;
            if (fs.statSync(f).size <= 5 * 1024 * 1024) lines = fs.readFileSync(f, 'utf8').split(NL);
          } catch {}
          fileCache.set(file, lines);
        }
        const lines = fileCache.get(file);
        const i = lines.findIndex(l => l.includes(needle));
        return i >= 0 ? i + 1 : 1;
      };

      const normalizeSeverity = value => {
        const s = str(value).toLowerCase();
        if (s === 'moderate') return 'medium';
        return SEVERITIES.includes(s) ? s : 'unknown';
      };
      const rank = s => SEVERITIES.includes(s) ? SEVERITIES.indexOf(s) : 4;
      const runs = [];
      const allFindings = [];

      function makeRun(kind, findings) {
        findings.sort((a, b) => rank(a.severity) - rank(b.severity));
        const rules = [];
        const ruleMap = new Map();
        const results = [];
        const scores = { critical: '9.5', high: '8.0', medium: '5.5', low: '2.0', unknown: '3.0' };
        for (const f of findings.slice(0, 5000)) {
          const id = plain(f.id || kind).slice(0, 200) || kind;
          const level = ['critical', 'high'].includes(f.severity) ? 'error' : f.severity === 'low' ? 'note' : 'warning';
          if (!ruleMap.has(id)) {
            ruleMap.set(id, rules.length);
            const numeric = Number(f.cvss);
            const score = Number.isFinite(numeric) && numeric > 0 && numeric <= 10 ? numeric.toFixed(1) : scores[f.severity];
            rules.push({
              id,
              shortDescription: { text: plain(f.title || id).slice(0, 1000) || id },
              fullDescription: { text: plain(f.title || id).slice(0, 1000) || id },
              help: { text: plain(f.help || f.message).slice(0, 2000) || 'Review this finding.' },
              defaultConfiguration: { level },
              properties: { tags: ['security', kind], 'security-severity': score }
            });
          }
          const uri = f.file.split('/').map(encodeURIComponent).join('/');
          const message = plain(f.message).slice(0, 2000) || 'Review this finding.';
          results.push({
            ruleId: id,
            ruleIndex: ruleMap.get(id),
            level,
            message: { text: message },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line || 1 } } }],
            partialFingerprints: {
              'orbitech/v1': crypto.createHash('sha256').update([kind, id, f.file, f.identity || '', f.domain || ''].join('\u0000')).digest('hex')
            }
          });
          allFindings.push({ ...f, level, message });
        }
        runs.push({
          tool: { driver: {
            name: kind === 'sbom' ? 'Orbitech SbomShield' : 'Orbitech DomainPosture',
            version: VERSION,
            informationUri: BASE + '/' + (kind === 'sbom' ? 'sbom-shield' : 'domain-posture'),
            rules
          } },
           results
        });
      }

       if (reports.sbom) {
        const r = reports.sbom;
        const findings = [];
        for (const x of r.cves.vulnerabilities) {
          const component = str(x.componentName) + '@' + str(x.componentVersion);
          const fixed = arr(x.fixedVersions).map(str).join(', ');
          findings.push({
            id: str(x.id) || 'SBOM-VULNERABILITY',
            severity: normalizeSeverity(x.severity),
            cvss: x.cvssScore,
            title: str(x.summary) || str(x.id) || 'Dependency vulnerability',
            message: str(x.id) + ' affects ' + component + '. ' + str(x.summary) +
              (fixed ? ' Fixed versions: ' + fixed + '.' : ' No fixed version was reported.'),
            help: fixed ? 'Upgrade ' + str(x.componentName) + ' to a fixed version: ' + fixed + '.' : 'Review the dependency and remove or replace the affected version.',
            file: sbomLocation,
            line: lineFor(sbomLocation, str(x.componentName)),
            identity: str(x.componentId) || component
          });
        }
        if (isObject(r.licenses)) {
          for (const x of arr(r.licenses.findings).filter(isObject)) {
            const status = str(x.status).toUpperCase();
            if (status !== 'FAIL') continue;
            const component = str(x.componentName) + '@' + str(x.componentVersion);
            findings.push({
              id: 'SBOM-LICENSE-VIOLATION', severity: 'medium',
              title: 'Dependency license violates the selected policy',
              message: component + ' (' + str(x.normalizedExpression || x.rawExpression || 'unknown license') + '): ' + str(x.reason),
              help: 'Review the license, replace the dependency, or adjust the license policy if appropriate.',
              file: sbomLocation, line: lineFor(sbomLocation, str(x.componentName)),
              identity: str(x.componentId) || component
            });
          }
        }
        if (reports.sbom.ntia && str(reports.sbom.ntia.verdict).toUpperCase() === 'FAIL') {
          findings.push({
            id: 'SBOM-NTIA-COMPLETENESS', severity: 'low',
            title: 'SBOM is missing NTIA minimum elements',
            message: 'SBOM completeness score: ' + str(r.ntia.score) + '/' + str(r.ntia.maxScore ?? 100) + '. ' +
              arr(r.ntia.missingFields).slice(0, 10).map(str).join('; '),
            help: 'Add the missing SBOM metadata and dependency relationships.',
            file: sbomLocation, line: 1, identity: 'ntia'
          });
        }
        makeRun('sbom', findings);
      }
      if (reports.domain) {
        const r = reports.domain;
        makeRun('domain', arr(r.remediations).filter(isObject).map(x => ({
          id: str(x.id) || 'DOMAIN-SECURITY',
          severity: normalizeSeverity(x.severity),
          title: str(x.issue) || 'Domain security finding',
          message: str(r.domain || domain) + ': ' + str(x.issue) + ' ' + str(x.recommendation),
          help: str(x.recommendation) || str(x.issue),
          file: domainLocation, line: 1, domain, identity: str(x.id)
        })));
      }

      // Use one stable category per check so later runs replace earlier findings.
      for (const r of runs) {
        if (r.tool.driver.name === 'Orbitech SbomShield') {
          (r.automationDetails ||= {}).id = 'orbitech-sbom' +
            (sbomFile ? '-' + crypto.createHash('sha256').update(sbomFile).digest('hex').slice(0, 12) : '') + '/run';
        } else {
          (r.automationDetails ||= {}).id = 'orbitech-domain-' +
            crypto.createHash('sha256').update(domain.toLowerCase()).digest('hex').slice(0, 12) + '/run';
        }
      }
      const sarif = {
        version: '2.1.0',
        runs
      };
      const sarifText = JSON.stringify(scrub(sarif), null, 2) + NL;
      const sarifPath = path.join(dir, 'results.sarif');
      fs.writeFileSync(sarifPath, sarifText, { mode: 0o600 });
      set('sarif-path', sarifPath);

      allFindings.sort((a, b) => rank(a.severity) - rank(b.severity));
      let failOn = get('fail-on', 'none').toLowerCase() || 'none';
      for (const f of allFindings) {
        let level = f.severity === 'low' ? 'notice' : 'warning';
        const isSbomVuln = f.file === sbomLocation && reports.sbom && !['SBOM-LICENSE-VIOLATION', 'SBOM-NTIA-COMPLETENESS'].includes(f.id) && !f.domain;
        if (isSbomVuln && SEVERITIES.includes(failOn) && SEVERITIES.includes(f.severity) && rank(f.severity) <= rank(failOn)) level = 'error';
        // Reserve most annotation capacity for findings; errors at the end still go to logs.
        if (level === 'error' && countsAnnotations.error >= 8) level = 'warning';
        if (level === 'warning' && countsAnnotations.warning >= 8) continue;
        if (level === 'notice' && countsAnnotations.notice >= 3) continue;
        annotate(level, f.message, f.file, f.line, f.domain ? 'Orbitech domain security' : 'Orbitech SBOM');
      }

      if (uploadSarif) {
        try {
          if (errors.length) {
            warnPublishing('SARIF was not uploaded because one of the checks failed, to avoid replacing previous code scanning results with an incomplete report.');
          } else {
            const gh = githubContext();
            if (!githubToken) throw new Error('github-token is missing');
            if (!env.GITHUB_SHA || !env.GITHUB_REF) throw new Error('commit and ref are missing');
            const response = await github(gh.url + '/code-scanning/sarifs', 'POST', {
              commit_sha: env.GITHUB_SHA,
              ref: env.GITHUB_REF,
              sarif: zlib.gzipSync(Buffer.from(sarifText)).toString('base64'),
              tool_name: MODE === 'sbom' ? 'Orbitech SbomShield' : 'Orbitech DomainPosture'
            });
            if (!response.ok) throw new Error('HTTP ' + response.status);
            const accepted = await json(response, 'GitHub SARIF upload');
            if (typeof accepted.id === 'string') set('sarif-upload-id', accepted.id);
            say('', 'GitHub accepted the SARIF report for code scanning.');
          }
        } catch (e) {
          warnPublishing('Could not upload SARIF to GitHub code scanning (' + e.message +
            '). Check security-events: write and that code scanning is available for this repository. Forked pull requests have read-only tokens. The SARIF file is still available through sarif-path.');
        }
      }
    }
  } catch (e) {
    errors.push(e.message || 'Could not write the report.');
  }

  try {
    set('threshold-exceeded', failures.length ? 'true' : 'false');
    if (failures.length || errors.length) {
      appendSummary(['### Check failures', '', ...[...failures, ...errors].map(x => '- ' + cell(x))]);
    }
    if (publishingWarnings.length) {
      appendSummary(['### Reporting warnings', '', ...publishingWarnings.map(x => '- ' + cell(x))]);
    }
  } catch (e) {
    errors.push(e.message);
  }

  if (prComment) {
    try {
      if (!['pull_request', 'pull_request_target'].includes(env.GITHUB_EVENT_NAME || '')) {
        say('', 'Pull request comment skipped: this run was not triggered by a pull request.');
      } else {
        const event = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH || '', 'utf8'));
        const number = isObject(event.pull_request) ? event.pull_request.number : event.number;
        if (!Number.isSafeInteger(number) || number <= 0) throw new Error('pull request number is missing');
        const gh = githubContext();
        if (!githubToken) throw new Error('github-token is missing');
        const commentId = get('comment-id') || 'default';
        if (!/^[A-Za-z0-9_.-]{1,80}$/.test(commentId)) throw new Error('comment-id must contain only letters, numbers, dots, underscores, or hyphens (maximum 80)');
        const marker = '<!-- orbitech-' + MODE + '-comment-' + commentId + ' -->';
        let body = marker + NL + reportSections.join(NL + NL) + NL + NL +
          'Informational results only; review findings before acting. [Orbitech credits](' + BUY + ')';
        body = redact(body);
        if (body.length > 60000) {
          body = body.slice(0, 59000) + NL + NL + 'Report shortened. See the workflow summary for more details.';
        }

        const commentsUrl = gh.url + '/issues/' + number + '/comments';
        const matches = [];
        let complete = false;
        for (let page = 1; page <= 50; page++) {
          const r = await github(commentsUrl + '?per_page=100&page=' + page);
          if (!r.ok) throw new Error('HTTP ' + r.status);
          const list = await r.json();
          if (!Array.isArray(list)) throw new Error('invalid comment list');
          for (const c of list) {
            if (isObject(c) && typeof c.body === 'string' && c.body.startsWith(marker + NL)) matches.push(c);
          }
          if (list.length < 100) { complete = true; break; }
        }
        if (!complete) throw new Error('too many comments to find the existing report safely');

        let existing;
        if (matches.length) {
          const me = await github(gh.base + '/user');
          let login;
          let userType;
          if (me.ok) {
            const user = await json(me, 'GitHub user');
            login = user.login;
          } else if ([401, 403, 404].includes(me.status)) {
            login = 'github-actions[bot]';
            userType = 'Bot';
          } else {
            throw new Error('HTTP ' + me.status);
          }
          if (typeof login !== 'string' || !login) throw new Error('could not identify the comment author');
          existing = matches.find(c => isObject(c.user) && c.user.login === login &&
            (!userType || c.user.type === userType) && Number.isSafeInteger(c.id));
        }
        if (existing && existing.body === body) {
          say('', 'Pull request comment is already up to date.');
        } else {
          const r = existing
            ? await github(gh.url + '/issues/comments/' + existing.id, 'PATCH', { body })
            : await github(commentsUrl, 'POST', { body });
          if (!r.ok) throw new Error('HTTP ' + r.status);
          say('', existing ? 'Updated the pull request comment.' : 'Created the pull request comment.');
        }
      }
    } catch (e) {
      const message = 'Could not write the pull request comment (' + (e && e.message ? e.message : 'Error') +
        '). Check pull-requests: write. Forked pull requests normally have read-only tokens. Results remain in the job summary.';
      warnPublishing(message);
      reportSections.push('- Warning: ' + cell(message));
    }
  }

  try {
    if (env.GITHUB_STEP_SUMMARY) {
      const footer = [
        '---', '',
        (trial ? 'Free trial: 25 lifetime checks per GitHub owner. ' : '') + '[Buy Orbitech credits](' + BUY + ')', '',
        'If this action helped you, please consider giving the orbitechllc/' + REPO + ' repository a star on GitHub.'
      ].join(NL);
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, redact([...reportSections, footer].join(NL + NL)) + NL + NL);
    }
  } catch (e) {
    errors.push(e.message);
  }
  for (const message of [...failures, ...errors]) {
    say('error', message);
    annotate('error', message);
  }
  return failures.length || errors.length ? 1 : 0;
}

module.exports = { run };
if (require.main === module) {
  run().then(code => { process.exitCode = code; }).catch(() => {
    console.log('[error] Orbitech action failed unexpectedly.');
    process.exitCode = 1;
  });
}
