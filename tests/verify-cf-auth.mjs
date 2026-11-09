// Regression test for the Cloudflare credential test.
//
// The bug it locks down: ssld used `GET /user/tokens/verify` as the gate for
// "is this token valid". Cloudflare only serves that endpoint to *user-owned*
// tokens — an account-owned token answers `401 Invalid API Token` even though it
// is perfectly valid and can manage zones. A real customer token behaved exactly
// like that, and the test reported 401 for a credential that worked.
//
// The mock below reproduces all four shapes of token, and the assertions state
// the rule the fix implemented: judge the credential by the work it can do, not
// by an identity endpoint.
//
// Usage: node tests/verify-cf-auth.mjs [baseUrl|port]
import http from 'node:http';

const rawBase = process.argv[2] || process.env.SSLD_BASE || 'http://127.0.0.1:17979';
const BASE = /^\d+$/.test(rawBase) ? `http://127.0.0.1:${rawBase}` : rawBase;

let passed = 0;
let failed = 0;
const check = (name, ok, extra = '') => {
  if (ok) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${extra ? ` — ${extra}` : ''}`); }
};

const json = (res, code, body) => {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
};
const readBody = (req) => new Promise((resolve) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
});

const TOKENS = {
  // A valid account-owned token: the user endpoint refuses it, zone listing works.
  account: 'cfat-account-owned',
  // A valid user-owned token: both endpoints work.
  user: 'cfat-user-owned',
  // Valid, can read zones, but only holds Zone:Read.
  readonly: 'cfat-readonly',
  // Rejected everywhere.
  dead: 'cfat-revoked',
};

const ZONES = [
  { id: 'z-iman', name: 'iman.us.ci' },
  { id: 'z-qzz', name: 'iman.qzz.io' },
];

const DNS_EDIT = ['#zone:read', '#dns_records:read', '#dns_records:edit'];
const READ_ONLY = ['#zone:read', '#dns_records:read'];

function startCfMock() {
  const state = { records: [], calls: [] };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://mock');
    // The endpoint carries the /client/v4 prefix; route on what follows it.
    const path = url.pathname.replace(/^\/client\/v4/, '') || '/';
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    state.calls.push(`${req.method} ${path}`);

    const invalid = () => json(res, 401, {
      success: false, errors: [{ code: 1000, message: 'Invalid API Token' }],
      messages: [], result: null,
    });

    // Identity endpoints. Note the asymmetry that caused the bug.
    if (path === '/user/tokens/verify') {
      if (token === TOKENS.user) return json(res, 200, { success: true, result: { id: 'tok', status: 'active' }, errors: [] });
      return invalid();
    }
    if (path === '/user') {
      if (token === TOKENS.user || token === TOKENS.account) return json(res, 200, { success: true, result: { email: 'ops@example.test' }, errors: [] });
      return json(res, 403, { success: false, errors: [{ code: 9109, message: 'Unauthorized to access requested resource' }], result: null });
    }

    // Capability endpoints — what actually matters.
    if (path === '/zones') {
      if (token === TOKENS.dead || !Object.values(TOKENS).includes(token)) return invalid();
      const perms = token === TOKENS.readonly ? READ_ONLY : DNS_EDIT;
      const result = ZONES.map((z) => ({
        id: z.id, name: z.name, status: 'active', permissions: perms,
        account: { id: 'acc-1', name: 'Example' },
      }));
      return json(res, 200, { success: true, result, result_info: { page: 1, per_page: 50, count: result.length, total_count: result.length, total_pages: 1 }, errors: [] });
    }

    const zoneRecords = path.match(/^\/zones\/([^/]+)\/dns_records$/);
    if (zoneRecords) {
      const zoneId = zoneRecords[1];
      const zone = ZONES.find((z) => z.id === zoneId);
      if (!zone) return json(res, 404, { success: false, errors: [{ code: 7003, message: 'Could not route to zones' }], result: null });
      if (token === TOKENS.readonly && req.method !== 'GET') {
        return json(res, 403, { success: false, errors: [{ code: 9109, message: 'Unauthorized to access requested resource' }], result: null });
      }
      if (req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}');
        const rec = { id: `rec-${state.records.length + 1}`, name: body.name, content: body.content, type: body.type };
        state.records.push({ ...rec, zone: zone.name });
        return json(res, 200, { success: true, result: rec, errors: [] });
      }
      if (req.method === 'GET') {
        const name = url.searchParams.get('name');
        const rows = state.records.filter((r) => r.zone === zone.name && (!name || r.name === name));
        return json(res, 200, { success: true, result: rows, errors: [] });
      }
      return json(res, 405, { success: false, errors: [{ code: 10000, message: 'method not allowed' }], result: null });
    }
    const delRecord = path.match(/^\/zones\/([^/]+)\/dns_records\/([^/]+)$/);
    if (delRecord && req.method === 'DELETE') {
      const before = state.records.length;
      state.records = state.records.filter((r) => r.id !== delRecord[2]);
      return json(res, 200, { success: true, result: { id: delRecord[2] }, errors: [] });
    }

    return json(res, 404, { success: false, errors: [{ code: 7000, message: 'no route' }], result: null });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, state, endpoint: `http://127.0.0.1:${server.address().port}/client/v4` }));
  });
}

async function call(method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { /* keep null */ }
  return { status: res.status, body: parsed, text };
}

// The API wraps success in {code, message, data} and failures in
// {code, message} with a non-zero code. `/accesses/{id}/test` nests the probe
// result under data.detail next to the credential's own fields.
const dataOf = (r) => {
  const d = (r.body && r.body.data) || {};
  return d.detail || d;
};
const errorText = (r) => {
  const b = r.body || {};
  return [b.message, b.error, b.detail, r.text].filter(Boolean).join(' ');
};

async function createAccess(endpoint, config) {
  const r = await call('POST', '/api/v1/accesses', {
    name: `cf ${Math.random().toString(36).slice(2, 8)}`,
    kind: 'dns',
    provider: 'cloudflare',
    config: { endpoint, ...config },
  });
  const id = dataOf(r).id ?? (r.body && r.body.id);
  if (!id) throw new Error(`could not create the credential: ${r.status} ${r.text}`);
  return id;
}

async function main() {
  const { server, state, endpoint } = await startCfMock();
  console.log(`Cloudflare mock on ${endpoint}`);
  console.log(`ssld on ${BASE}\n`);

  // 1. Account-owned token: user endpoint says 401, zone listing says 200.
  {
    state.calls.length = 0;
    const id = await createAccess(endpoint, { api_key: TOKENS.account });
    const r = await call('POST', `/api/v1/accesses/${id}/test`);
    const d = dataOf(r);
    check('account-owned token passes the test', r.status < 300 && d.reachable === true,
      `${r.status} ${errorText(r)} ${JSON.stringify(d).slice(0, 200)}`);
    check('the test lists the zones the token can see', (d.zones || []).includes('iman.us.ci'),
      JSON.stringify(d.zones));
    check('the test reports DNS:Edit as granted', /DNS:Edit granted/.test(d.summary || ''), d.summary);
    check('authentication is judged by zone listing, not /user/tokens/verify',
      state.calls.includes('GET /zones'), state.calls.join(', '));
    // The old false negative must not come back as the reported reason.
    check('no 401 snippet leaks into a successful summary',
      !/401/.test(d.summary || ''), d.summary);
  }

  // 2. Same token with a test domain: write, read back, delete.
  {
    state.records.length = 0;
    const id = await createAccess(endpoint, { api_key: TOKENS.account, test_domain: 'app.iman.us.ci' });
    const r = await call('POST', `/api/v1/accesses/${id}/test`);
    const d = dataOf(r);
    const wt = d.write_test || {};
    check('write test runs on a real domain', wt.written === true, JSON.stringify(wt).slice(0, 240));
    check('app.iman.us.ci resolves to the iman.us.ci zone', wt.zone === 'iman.us.ci', String(wt.zone));
    check('the record is visible through the provider API', wt.visible === true, JSON.stringify(wt).slice(0, 200));
    check('the record is removed again', wt.removed === true, JSON.stringify(wt).slice(0, 200));
    check('no TXT record is left behind', state.records.length === 0, `${state.records.length} pending`);
  }

  // 3. A user-owned token keeps working (the fix must not regress this).
  {
    const id = await createAccess(endpoint, { api_key: TOKENS.user });
    const r = await call('POST', `/api/v1/accesses/${id}/test`);
    const d = dataOf(r);
    check('user-owned token still passes', r.status < 300 && d.reachable === true,
      `${r.status} ${errorText(r)}`);
    check('user-owned token also reports its zones', (d.zones || []).length === 2, JSON.stringify(d.zones));
  }

  // 4. Valid token without DNS:Edit: pass the test, warn about the gap.
  {
    const id = await createAccess(endpoint, { api_key: TOKENS.readonly });
    const r = await call('POST', `/api/v1/accesses/${id}/test`);
    const d = dataOf(r);
    check('a read-only token still authenticates', r.status < 300 && d.reachable === true,
      `${r.status} ${errorText(r)}`);
    check('the summary warns that writing will fail', /no DNS:Edit/.test(d.summary || ''), d.summary);
  }

  // 5. A genuinely dead token: fail, and explain the account-owned trap.
  {
    const id = await createAccess(endpoint, { api_key: TOKENS.dead });
    const r = await call('POST', `/api/v1/accesses/${id}/test`);
    const err = errorText(r);
    check('a revoked token fails the test', r.status >= 300 || dataOf(r).reachable !== true, `${r.status}`);
    check('the failure names the Cloudflare error', /Invalid API Token|1000/.test(err), err.slice(0, 240));
    check('the failure explains the account-owned 401 trap', /account-owned/.test(err), err.slice(0, 400));
    check('the failure tells the operator what to grant', /Zone:Read|DNS:Edit/.test(err), err.slice(0, 400));
  }

  server.close();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error('verification crashed:', e);
  process.exit(1);
});
