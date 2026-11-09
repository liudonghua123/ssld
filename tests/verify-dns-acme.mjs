// End-to-end verification of the DNS credential test and the ACME issuance
// path, without touching a real CA or a real domain.
//
// It starts two local mocks — a Cloudflare API and an ACME directory — signs
// the CSR that ssld submits with a throwaway CA, and then drives the real HTTP
// API of a running ssld instance. What it proves:
//   * the credential test authenticates, resolves app.iman.us.ci to the
//     iman.us.ci zone (not us.ci), writes a TXT record, reads it back and
//     deletes it;
//   * issuance sends "*.app.iman.us.ci" as a wildcard identifier, skips an
//     authorization that is already valid, and cleans up its TXT records;
//   * a failing challenge leaves no records behind.
//
// Usage: node tests/verify-dns-acme.mjs [baseUrl]
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const rawBase = process.argv[2] || process.env.SSLD_BASE || 'http://127.0.0.1:17979';
// Accept either a full URL or a bare port, like tests/smoke.js does.
const BASE = /^\d+$/.test(rawBase) ? `http://127.0.0.1:${rawBase}` : rawBase;
const OPENSSL = process.env.OPENSSL || 'openssl';

let passed = 0;
let failed = 0;
const check = (name, ok, extra = '') => {
  if (ok) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${extra ? ` — ${extra}` : ''}`); }
};

const json = (res, code, body, headers = {}) => {
  res.writeHead(code, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};
const readBody = (req) => new Promise((resolve) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
});
const jwsPayload = (body) => {
  try { return JSON.parse(Buffer.from(body.payload || '', 'base64url').toString('utf8')); }
  catch { return null; }
};
// A POST-as-GET must carry an *empty* payload (RFC 8555 §6.3), which base64url
// encodes to "". Real CAs answer 400 "Invalid status value" for anything else —
// Let's Encrypt included. Mirroring that here is what catches a client that
// serialises `null` into the payload instead of leaving it blank; a lenient mock
// accepts both and hides the bug.
const requireEmptyPayload = async (req, res) => {
  let body = {};
  try { body = JSON.parse((await readBody(req)) || '{}'); } catch { body = {}; }
  if (body.payload !== '') {
    json(res, 400, { type: 'urn:ietf:params:acme:error:malformed', detail: 'Invalid status value' });
    return false;
  }
  return true;
};

// ---------------------------------------------------------------- Cloudflare
function startCfMock() {
  const state = {
    zones: [
      { id: 'zone-iman', name: 'iman.us.ci', status: 'active' },
      { id: 'zone-test', name: 'example.test', status: 'active' },
    ],
    records: [],
    calls: [],
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://mock');
    state.calls.push(`${req.method} ${url.pathname}${url.search}`);
    if (url.pathname === '/user/tokens/verify') return json(res, 200, { success: true, result: { status: 'active' } });
    if (url.pathname === '/zones' && req.method === 'GET') return json(res, 200, { success: true, result: state.zones });

    const recs = url.pathname.match(/^\/zones\/([^/]+)\/dns_records$/);
    if (recs) {
      const zone = recs[1];
      if (!state.zones.some((z) => z.id === zone)) {
        return json(res, 404, { success: false, errors: [{ message: 'zone not found' }] });
      }
      if (req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}');
        const record = { id: `rec-${state.records.length + 1}`, zone, type: body.type, name: body.name, content: body.content };
        state.records.push(record);
        return json(res, 200, { success: true, result: record });
      }
      if (req.method === 'GET') {
        const name = url.searchParams.get('name');
        const type = url.searchParams.get('type');
        const rows = state.records.filter((r) => r.zone === zone
          && (!name || r.name === name) && (!type || r.type === type));
        return json(res, 200, { success: true, result: rows });
      }
    }
    const one = url.pathname.match(/^\/zones\/([^/]+)\/dns_records\/([^/]+)$/);
    if (one && req.method === 'DELETE') {
      const before = state.records.length;
      state.records = state.records.filter((r) => r.id !== one[2]);
      return json(res, 200, { success: true, result: { id: one[2] }, removed: before - state.records.length });
    }
    return json(res, 404, { success: false, errors: [{ message: `mock cloudflare: no route ${req.method} ${url.pathname}` }] });
  });
  return { server, state };
}

// ---------------------------------------------------------------------- ACME
function startAcmeMock({ caCert, caKey, workDir }) {
  let nonceSeq = 0;
  let seq = 0;
  const authzs = new Map();
  const orders = new Map();
  const seenOrders = [];
  const seenAccountCalls = [];
  let certPem = '';

  const base = () => `http://127.0.0.1:${server.address().port}`;

  const authzBody = (a) => {
    const url = `${base()}/chall/${a.id}`;
    if (a.mode === 'already-valid') {
      // What a CA returns for a domain validated earlier over HTTP: the
      // challenges array holds only the method that succeeded.
      return { status: 'valid', expires: '2027-01-01T00:00:00Z',
        identifier: { type: 'dns', value: a.domain },
        challenges: [{ type: 'http-01', url, status: 'valid', token: `http-${a.id}` }] };
    }
    return { status: 'pending', identifier: { type: 'dns', value: a.domain },
      ...(a.wildcard ? { wildcard: true } : {}),
      challenges: [{ type: 'dns-01', url, status: 'pending', token: `tok-${a.id}` }] };
  };

  const orderBody = (id) => {
    const o = orders.get(id);
    const allValid = o.authz.every((a) => a.status === 'valid');
    const anyInvalid = o.authz.some((a) => a.status === 'invalid');
    const status = anyInvalid ? 'invalid' : !allValid ? 'pending' : (o.certificate ? 'valid' : 'ready');
    return { status, identifiers: o.identifiers, authorizations: o.authz.map((a) => `${base()}/authz/${a.id}`),
      finalize: `${base()}/finalize/${id}`,
      ...(o.certificate ? { certificate: `${base()}/cert/${id}` } : {}) };
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://mock');
    const p = url.pathname;
    res.setHeader('Replay-Nonce', `nonce-${++nonceSeq}`);
    if (p === '/') {
      return json(res, 200, { newNonce: `${base()}/new-nonce`, newAccount: `${base()}/new-account`,
        newOrder: `${base()}/new-order`, revokeCert: `${base()}/revoke`, keyChange: `${base()}/key-change` });
    }
    if (p === '/new-nonce') { res.writeHead(200); return res.end(); }
    if (p === '/new-account') {
      // RFC 8555 §6.2: newAccount must embed the JWK and must not carry a kid.
      // A client that reuses a stored kid here gets "No embedded JWK in JWS
      // header" from a real CA, and silently signs nothing on a lenient mock.
      let jws = {};
      try { jws = JSON.parse((await readBody(req)) || '{}'); } catch { jws = {}; }
      let head = {};
      try { head = JSON.parse(Buffer.from(jws.protected || '', 'base64url').toString('utf8')); } catch { head = {}; }
      if (!head.jwk || head.kid) {
        return json(res, 400, { type: 'urn:ietf:params:acme:error:malformed',
          detail: 'Unable to validate JWS :: No embedded JWK in JWS header' });
      }
      seenAccountCalls.push({ jwk: true, kid: !!head.kid });
      return json(res, 201, { status: 'valid' }, { Location: `${base()}/acct/1` });
    }

    if (p === '/new-order') {
      const payload = jwsPayload(JSON.parse((await readBody(req)) || '{}'));
      const id = ++seq;
      const identifiers = payload.identifiers || [];
      seenOrders.push(identifiers.map((i) => i.value));
      const authz = identifiers.map((i, idx) => {
        const wildcard = i.value.startsWith('*.');
        const domain = i.value.replace(/^\*\./, '');
        const mode = domain === 'www.example.test' ? 'already-valid'
          : domain === 'broken.example.test' ? 'failing' : 'normal';
        const a = { id: `${id}-${idx}`, domain, wildcard, mode, status: mode === 'already-valid' ? 'valid' : 'pending' };
        authzs.set(a.id, a);
        return a;
      });
      orders.set(id, { identifiers, authz, certificate: false });
      return json(res, 201, orderBody(id), { Location: `${base()}/order/${id}` });
    }

    let m = p.match(/^\/authz\/(.+)$/);
    if (m) {
      if (!(await requireEmptyPayload(req, res))) return;
      const a = authzs.get(m[1]);
      if (!a) return json(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'unknown authz' });
      return json(res, 200, authzBody(a));
    }

    m = p.match(/^\/chall\/(.+)$/);
    if (m) {
      const a = authzs.get(m[1]);
      if (!a) return json(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: 'unknown challenge' });
      if (req.method === 'POST') {
        const body = await readBody(req);
        // An empty payload is POST-as-GET; anything else triggers validation.
        const payload = jwsPayload(JSON.parse(body || '{}'));
        if (payload === null) {
          a.status = a.mode === 'failing' ? 'invalid' : 'valid';
        }
      }
      return json(res, 200, { type: 'dns-01', url: `${base()}/chall/${a.id}`, status: a.status, token: `tok-${a.id}` });
    }

    m = p.match(/^\/order\/(\d+)$/);
    if (m) {
      if (!(await requireEmptyPayload(req, res))) return;
      return json(res, 200, orderBody(Number(m[1])));
    }

    m = p.match(/^\/finalize\/(\d+)$/);
    if (m) {
      const payload = jwsPayload(JSON.parse((await readBody(req)) || '{}'));
      const der = Buffer.from(payload.csr, 'base64url');
      const body64 = der.toString('base64').match(/.{1,64}/g).join('\n');
      const csrPath = path.join(workDir, 'req.pem');
      fs.writeFileSync(csrPath, `-----BEGIN CERTIFICATE REQUEST-----\n${body64}\n-----END CERTIFICATE REQUEST-----\n`);
      const leafPath = path.join(workDir, 'leaf.pem');
      execFileSync(OPENSSL, ['x509', '-req', '-in', csrPath, '-CA', caCert, '-CAkey', caKey,
        '-CAcreateserial', '-days', '90', '-copy_extensions', 'copy', '-out', leafPath], { stdio: 'ignore' });
      certPem = fs.readFileSync(leafPath, 'utf8');
      orders.get(Number(m[1])).certificate = true;
      return json(res, 200, { status: 'processing' });
    }

    m = p.match(/^\/cert\/(\d+)$/);
    if (m) {
      if (!(await requireEmptyPayload(req, res))) return;
      res.writeHead(200, { 'Content-Type': 'application/pem-certificate-chain' });
      return res.end(certPem);
    }
    return json(res, 404, { type: 'urn:ietf:params:acme:error:malformed', detail: `mock acme: no route ${p}` });
  });

  return { server, seenOrders, seenAccountCalls };
}

// ---------------------------------------------------------------------- HTTP
async function req(method, route, body) {
  const res = await fetch(`${BASE}${route}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { /* keep raw */ }
  return { status: res.status, code: parsed?.code, data: parsed?.data, message: parsed?.message, raw: text };
}
const listen = (srv) => new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(srv.address().port)));

// ----------------------------------------------------------------------- main
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssld-mock-'));
const caKey = path.join(workDir, 'ca.key');
const caCert = path.join(workDir, 'ca.crt');
execFileSync(OPENSSL, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', caKey, '-out', caCert, '-days', '3650', '-subj', '/CN=ssld mock CA'], { stdio: 'ignore' });

const cf = startCfMock();
const acme = startAcmeMock({ caCert, caKey, workDir });
const cfPort = await listen(cf.server);
const acmePort = await listen(acme.server);
const cfEndpoint = `http://127.0.0.1:${cfPort}`;
const acmeDir = `http://127.0.0.1:${acmePort}/`;

console.log(`\nmock cloudflare ${cfEndpoint}\nmock acme       ${acmeDir}\nssld            ${BASE}\n`);

try {
  // --- credential -----------------------------------------------------------
  const cred = await req('POST', '/api/v1/accesses', {
    name: 'mock cloudflare', kind: 'dns', provider: 'cloudflare',
    config: { api_key: 'mock-token', endpoint: cfEndpoint, test_domain: 'app.iman.us.ci' },
  });
  const credId = cred.data?.id;
  check('credential created', !!credId, cred.raw.slice(0, 120));

  // --- test: auth + zone resolution + write/read/delete ---------------------
  const tested = await req('POST', `/api/v1/accesses/${credId}/test`);
  check('credential test succeeds', tested.code === 0, `${tested.code} ${tested.message}`);
  const detail = tested.data?.detail || {};
  check('test reports a summary', typeof detail.summary === 'string' && detail.summary.length > 0, JSON.stringify(detail));
  check('test resolved the zone iman.us.ci', cf.state.records.every((r) => r.zone === 'zone-iman'),
    JSON.stringify(cf.state.records));
  check('test never queried the wrong zone (us.ci)',
    !cf.state.calls.some((c) => c.includes('/zones/us.ci/')), cf.state.calls.join(' | '));
  check('test wrote then removed the probe record',
    detail.write_test?.written === true && detail.write_test?.removed === true, JSON.stringify(detail.write_test));
  check('no probe record left behind', cf.state.records.length === 0, JSON.stringify(cf.state.records));

  // --- issuance: base + wildcard + a reused authorization -------------------
  const applied = await req('POST', '/api/v1/certificates/apply', {
    name: 'wildcard-app', domains: ['app.iman.us.ci', '*.app.iman.us.ci', 'www.example.test'],
    ca: 'letsencrypt', cadirurl: acmeDir, email: 'ops@example.test', algorithm: 'EC256',
    dns_access_id: credId, skip_check: true, force: true, max_wait: 1, certificate_timeout: 20,
  });
  check('issuance succeeds', applied.code === 0, `${applied.code} ${applied.message}`);
  const domains = applied.data?.domains || [];
  check('certificate carries the wildcard SAN', domains.includes('*.app.iman.us.ci'), JSON.stringify(domains));
  check('certificate carries the base SAN', domains.includes('app.iman.us.ci'), JSON.stringify(domains));
  const sent = acme.seenOrders.flat();
  check('newOrder sent the wildcard identifier intact', sent.includes('*.app.iman.us.ci'), JSON.stringify(acme.seenOrders));
  check('no duplicate identifiers were sent',
    acme.seenOrders.every((ids) => new Set(ids).size === ids.length), JSON.stringify(acme.seenOrders));

  // The failure that came back from a real CA was "No embedded JWK in JWS
  // header" *on the second issuance*: by then an account is stored with a kid,
  // and that kid used to leak into the newAccount header. Assert the account
  // really was stored, so the next applies exercise the reuse path rather than
  // passing because every call happened to start from a blank slate.
  const accounts = await req('GET', '/api/v1/acme/accounts');
  const storedAccount = (accounts.data?.list || []).find((a) => a.ca === 'letsencrypt');
  check('the account was persisted with a kid before the next issuance',
    !!storedAccount && String(storedAccount.kid || '').length > 0, JSON.stringify(accounts.data));
  check('newAccount embeds a JWK and never a kid',
    acme.seenAccountCalls.length > 0 && acme.seenAccountCalls.every((c) => c.jwk && !c.kid),
    JSON.stringify(acme.seenAccountCalls));
  check('challenge records were cleaned up after issuance',
    cf.state.records.length === 0, JSON.stringify(cf.state.records));

  // --- a reused authorization must not demand dns-01 ------------------------
  const reused = await req('POST', '/api/v1/certificates/apply', {
    name: 'reused-authz', domains: ['www.example.test'],
    ca: 'letsencrypt', cadirurl: acmeDir, email: 'ops@example.test', algorithm: 'EC256',
    dns_access_id: credId, skip_check: true, force: true, max_wait: 1, certificate_timeout: 20,
  });
  check('already-valid authorization is skipped instead of failing',
    reused.code === 0, `${reused.code} ${reused.message}`);

  // --- a failing challenge must still clean up -----------------------------
  const broken = await req('POST', '/api/v1/certificates/apply', {
    name: 'broken', domains: ['broken.example.test'],
    ca: 'letsencrypt', cadirurl: acmeDir, email: 'ops@example.test', algorithm: 'EC256',
    dns_access_id: credId, skip_check: true, force: true, max_wait: 1, certificate_timeout: 20,
  });
  check('failing challenge reports an error', broken.code !== 0, broken.raw.slice(0, 160));
  check('failing challenge message names the domain',
    String(broken.message || '').includes('broken.example.test'), String(broken.message));
  check('no TXT records survive a failed issuance',
    cf.state.records.length === 0, JSON.stringify(cf.state.records));

  // Three issuances ran, the second and third against the stored account, so a
  // header that reused the stored kid would have been caught here — this is the
  // regression the real CA reported.
  check('all three issuances signed newAccount with a JWK, not the stored kid',
    acme.seenAccountCalls.length >= 3 && acme.seenAccountCalls.every((c) => c.jwk && !c.kid),
    JSON.stringify(acme.seenAccountCalls));

  await req('DELETE', `/api/v1/accesses/${credId}`);
} finally {
  cf.server.close();
  acme.server.close();
  fs.rmSync(workDir, { recursive: true, force: true });
}

console.log(`\nRESULT: ${passed} passed, ${failed} failed\n`);
process.exit(failed ? 1 : 0);
