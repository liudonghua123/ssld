//! ACME v2 client: directory discovery, nonce handling, account registration
//! with optional EAB, DNS-01 challenges, order finalisation, certificate
//! download and RFC 9773 ARI renewal hints. No ACME library dependency.
use crate::crypto::{b64url, b64url_decode, pem_to_der, JwsKey};
use crate::error::{AppError, Result};
use crate::models::{now, Access, AcmeAccount, Eab};
use crate::state::Shared;
use crate::store::next_id;
use hmac::Mac;
use serde_json::{json, Value};

pub struct IssueRequest {
    pub domains: Vec<String>,
    pub ca: String,
    pub cadirurl: String,
    pub email: String,
    pub algorithm: String,
    pub dns_access: Access,
    pub eab: Option<Eab>,
    pub account: Option<AcmeAccount>,
    pub max_wait: u64,
    pub certificate_timeout: u64,
    pub ari_enabled: bool,
    pub replaces_cert_id: Option<String>,
    pub nameservers: Vec<String>,
    pub skip_check: bool,
}

#[derive(Clone, Debug, Default)]
pub struct IssueResult {
    pub cert_pem: String,
    pub key_pem: String,
    pub issuer_pem: String,
    pub ca: String,
    pub domains: Vec<String>,
    pub account_id: i64,
    pub renewal_info: Value,
}

pub struct Acme<'a> {
    core: &'a Shared,
    dir: Value,
    key: JwsKey,
    kid: String,
    nonce: String,
    client: reqwest::Client,
}

fn header(resp: &reqwest::Response, name: &str) -> Option<String> {
    resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// Pull `detail` out of an RFC 7807 style ACME problem document, falling back
/// to the raw body so nothing is silently swallowed.
fn problem_detail(body: &str) -> String {
    let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let detail = parsed.get("detail").and_then(|d| d.as_str())
        .or_else(|| parsed.get("type").and_then(|t| t.as_str()));
    match detail {
        Some(d) => format!("{d}"),
        None => {
            let mut s = body.replace(['\n', '\r'], " ");
            s.truncate(s.char_indices().nth(200).map(|(i, _)| i).unwrap_or(s.len()));
            s
        }
    }
}

impl<'a> Acme<'a> {
    pub async fn new(core: &'a Shared, cadirurl: &str, account: Option<&AcmeAccount>, proxy: Option<&str>) -> Result<Self> {
        let client = if let Some(p) = proxy.filter(|s| !s.is_empty()) {
            reqwest::Client::builder().proxy(reqwest::Proxy::all(p).map_err(|e| AppError::bad_request(format!("proxy: {e}")))?)
                .build().map_err(|e| AppError::internal(format!("http client: {e}")))?
        } else { core.http.clone() };
        let resp = client.get(cadirurl).send().await?;
        if !resp.status().is_success() {
            return Err(AppError::bad_gateway(format!("ACME directory returned {}", resp.status())));
        }
        let dir: Value = resp.json().await?;
        let key = match account {
            Some(a) if !a.private_key.is_empty() => JwsKey::from_pkcs8_pem(&a.private_key)?,
            _ => JwsKey::generate()?,
        };
        let kid = account.map(|a| a.kid.clone()).filter(|k| !k.is_empty())
            .or_else(|| account.and_then(|a| a.registration.get("kid").and_then(|v| v.as_str()).map(str::to_string)))
            .unwrap_or_default();
        Ok(Self { core, dir, key, kid, nonce: String::new(), client })
    }

    fn endpoint(&self, name: &str) -> Result<String> {
        self.dir.get(name).and_then(|v| v.as_str()).map(str::to_string)
            .ok_or_else(|| AppError::bad_gateway(format!("ACME directory is missing {name}")))
    }

    async fn fresh_nonce(&mut self) -> Result<String> {
        let url = self.endpoint("newNonce")?;
        let resp = self.client.head(&url).send().await?;
        let nonce = header(&resp, "replay-nonce")
            .ok_or_else(|| AppError::bad_gateway("ACME server did not return Replay-Nonce"))?;
        self.nonce = nonce.clone();
        Ok(nonce)
    }

/// One signed request. `as_jwk` chooses the authentication half of the header:
/// `true` embeds the account public key, `false` uses the account `kid`.
///
/// Returns status, headers and body; non-2xx is left to the caller because the
/// right recovery differs per endpoint (a stale `replaces` is droppable, a
/// rejected account is not).
async fn send(&mut self, url: &str, payload: Value, as_jwk: bool) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
    // A stale nonce is the most common transient ACME failure, and a retry with
    // a fresh one always succeeds, so do it once instead of surfacing the 400.
    for attempt in 0..2 {
        if self.nonce.is_empty() { self.fresh_nonce().await?; }
        let kid = if as_jwk || self.kid.is_empty() { None } else { Some(self.kid.clone()) };
        let jws = self.key.sign(&json!({"alg":"ES256"}), &payload, kid.as_deref(), &self.nonce, url)?;
        let resp = self.client.post(url)
            .header("Content-Type", "application/jose+json")
            .body(serde_json::to_vec(&jws)?).send().await?;
        if let Some(n) = header(&resp, "replay-nonce") { self.nonce = n; }
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.bytes().await?.to_vec();
        if attempt == 0 && status == 400 && String::from_utf8_lossy(&body).contains("badNonce") {
            self.nonce.clear();
            continue;
        }
        return Ok((status, headers, body));
    }
    unreachable!("the retry loop above always returns")
}

/// Signed POST-as-GET / POST authenticated with the account `kid`.
async fn post(&mut self, url: &str, payload: Value) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
    self.send(url, payload, false).await
}

/// POST authenticated with the embedded account JWK instead of a `kid`.
///
/// `newAccount` is the only endpoint RFC 8555 §6.2 defines this way. It is a
/// separate entry point rather than a flag so the invariant is structural: this
/// request never reads `self.kid`. That matters because `Acme::new` fills `kid`
/// from the stored account, so after the first successful registration *every*
/// later issuance would otherwise send `kid` on `newAccount` and be answered
/// with `400 malformed :: No embedded JWK in JWS header`.
async fn post_jwk(&mut self, url: &str, payload: Value) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>)> {
    self.send(url, payload, true).await
}

/// POST-as-GET. Non-2xx responses become errors that carry the ACME problem
/// detail, otherwise callers see an empty object and report the wrong cause.
async fn get(&mut self, url: &str) -> Result<Value> {
    let (status, _, body) = self.post(url, Value::Null).await?;
    let text = String::from_utf8_lossy(&body).to_string();
    if status >= 300 {
        // 401/403 here almost always means the stored account key belongs to a
        // different directory than the one we are now talking to.
        let hint = if status == 401 || status == 403 {
            " — this account's key was not accepted by this directory; it may have been registered against a different ACME server"
        } else { "" };
        return Err(AppError::bad_gateway(format!(
            "ACME POST-as-GET {url} failed ({status}): {}{hint}", problem_detail(&text))));
    }
    serde_json::from_str(&text).map_err(|e| AppError::bad_gateway(format!("ACME response: {e}: {text}")))
}

    fn eab_jws(&self, kid: &str, hmac_encoded: &str, new_account_url: &str) -> Result<Value> {
        let secret = b64url_decode(hmac_encoded)?;
        let protected = json!({"alg":"HS256","kid":kid,"url":new_account_url});
        let payload = self.key.jwk.clone();
        let signing_input = format!("{}.{}",
            b64url(serde_json::to_vec(&protected)?.as_slice()),
            b64url(serde_json::to_vec(&payload)?.as_slice()));
        let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(&secret)
            .map_err(|e| AppError::bad_request(format!("EAB secret: {e}")))?;
        mac.update(signing_input.as_bytes());
        let sig = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, mac.finalize().into_bytes());
        Ok(json!({"protected": b64url(serde_json::to_vec(&protected)?.as_slice()),
                  "payload": b64url(serde_json::to_vec(&payload)?.as_slice()), "signature": sig}))
    }

    async fn register(&mut self, req: &IssueRequest) -> Result<AcmeAccount> {
        let url = self.endpoint("newAccount")?;
        let mut payload = json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", req.email)]
        });
        if let Some(eab) = &req.eab {
            let binding = self.eab_jws(&eab.kid, &eab.hmac_encoded, &url)?;
            payload.as_object_mut().unwrap().insert("externalAccountBinding".into(), binding);
        }
        // RFC 8555 §6.2 / §7.3: `newAccount` must carry an embedded JWK and no
        // `kid`. `post_jwk` enforces that by construction, so a stored account
        // can never leak its `kid` into this request. The call stays idempotent:
        // the CA returns the existing account when the key is already registered.
        let (status, headers, body) = self.post_jwk(&url, payload).await?;
        if status >= 300 {
            let raw = String::from_utf8_lossy(&body).to_string();
            let low = raw.to_lowercase();
            let hint = if low.contains("jwk") || low.contains("jws") {
                " — the request was signed with an embedded JWK and no kid, exactly as RFC 8555 §6.2 \
                 requires, so the CA is objecting to the key itself or to the binding it is wrapped in"
            } else if low.contains("external account") || low.contains("eab") {
                " — check the EAB kid and HMAC key belong to this CA; the HMAC key is the base64url \
                 value the CA issued, not its hex spelling"
            } else if status == 400 && low.contains("contact") {
                " — the contact address was refused; some CAs reject free-mail domains or addresses \
                 already bound to another account"
            } else {
                ""
            };
            return Err(AppError::bad_gateway(format!(
                "ACME account registration failed ({status}): {raw}{hint}")));
        }
        let kid = headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        self.kid = kid.clone();
        let registration: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
        let acct = AcmeAccount {
            id: req.account.as_ref().map(|a| a.id).unwrap_or(0),
            email: req.email.clone(), ca: req.ca.clone(), private_key: self.key.pkcs8_pem(),
            registration, kid, hmac_encoded: req.eab.as_ref().map(|e| e.hmac_encoded.clone()).unwrap_or_default(),
            cadirurl: req.cadirurl.clone(), created_at: now(), updated_at: now(),
        };
        let saved = self.core.store.mutate(|db| {
            let item = if acct.id > 0 { acct.clone() } else {
                let mut a = acct.clone(); a.id = next_id(db, "acme_account"); a
            };
            if let Some(slot) = db.acme_accounts.iter_mut().find(|a| a.id == item.id) { *slot = item.clone(); }
            else { db.acme_accounts.push(item.clone()); }
            item
        })?;
        let _ = self.core.emit("acme.account_registered", "acme", json!({
            "ca": saved.ca, "email": saved.email, "account_id": saved.id
        })).await;
        Ok(saved)
    }

    async fn renewal_info(&mut self, cert_pem: &str) -> Value {
        let base = match self.dir.get("renewalInfo").and_then(|v| v.as_str()) { Some(v) => v.to_string(), None => return Value::Null };
        let cert_id = match ari_cert_id(cert_pem) { Ok(id) => id, Err(_) => return Value::Null };
        let url = format!("{base}/{cert_id}");
        match self.client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r.json().await.unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    async fn wait(&self, seconds: u64) { tokio::time::sleep(std::time::Duration::from_secs(seconds.min(10))).await; }
}

/// Full ACME issuance flow. Returns the PEM chain, private key and account id.
pub async fn issue(core: &Shared, req: IssueRequest) -> Result<IssueResult> {
    // Challenge records must not outlive a failed attempt: the next order would
    // publish two values for the same name and the CA would pick the stale one.
    let mut cleanup: Vec<(String, String, String)> = Vec::new();
    let access = req.dns_access.clone();
    let result = issue_flow(core, req, &mut cleanup).await;
    if result.is_err() {
        for (domain, token, key_auth) in &cleanup {
            let _ = crate::dns::set_record(core, &access, domain, token, key_auth, "cleanup").await;
        }
    }
    result
}

/// Deduplicate while preserving order. A wildcard keeps its `*.` prefix: that
/// is what RFC 8555 §7.1.3 expects in a newOrder identifier, and stripping it
/// both breaks wildcard issuance and collides with the base domain.
fn normalise_domains(domains: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    domains.iter()
        .map(|d| d.trim().trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty() && seen.insert(d.clone()))
        .collect()
}

async fn issue_flow(core: &Shared, mut req: IssueRequest, cleanup_targets: &mut Vec<(String, String, String)>) -> Result<IssueResult> {
    req.domains = normalise_domains(&req.domains);
    if req.domains.is_empty() { return Err(AppError::bad_request("domains is required")); }
    let mut acme = Acme::new(core, &req.cadirurl, req.account.as_ref(), None).await?;
    let account = acme.register(&req).await?;

    // RFC 9773: when ARI is enabled, derive the certID of the certificate we
    // are replacing and pass it as `replaces` on the new order. The CA's
    // renewalInfo endpoint also tells us its suggested renewal window.
    //
    // Prefer a certificate whose name set matches exactly; falling back to any
    // overlap would let a certificate for another name become the "predecessor".
    let mut replaces = req.replaces_cert_id.clone();
    let renewal = if req.ari_enabled {
        let snapshot = core.store.snapshot().certs;
        let exact = snapshot.iter().find(|c| {
            c.domains.len() == req.domains.len() && req.domains.iter().all(|d| c.domains.contains(d))
        });
        let existing = exact.or_else(|| snapshot.iter().find(|c| c.domains.iter().any(|d| req.domains.contains(d)))).cloned();
        if let Some(existing) = existing {
            if replaces.is_none() { replaces = ari_cert_id(&existing.cert).ok(); }
            acme.renewal_info(&existing.cert).await
        } else { Value::Null }
    } else { Value::Null };

    let identifiers: Vec<Value> = req.domains.iter().map(|d| json!({"type":"dns","value": d})).collect();
    let mut order_payload = json!({ "identifiers": identifiers });
    if let Some(id) = &replaces {
        order_payload.as_object_mut().unwrap().insert("replaces".into(), json!(id));
        let _ = core.emit("acme.ari_replacement", "acme", json!({
            "cert_id": id, "domains": req.domains, "suggested_window": renewal.get("suggestedWindow").cloned().unwrap_or(Value::Null)
        })).await;
    }
    let order_url = acme.endpoint("newOrder")?;
    let mut attempt = acme.post(&order_url, order_payload.clone()).await?;
    // The `replaces` hint is an optimisation, never a requirement. A CA answers
    // 404 when the certID names a certificate it did not issue — an imported
    // certificate, or one from a previous CA — so drop the hint and retry once
    // instead of failing an issuance that would otherwise succeed.
    if attempt.0 >= 300 && order_payload.get("replaces").is_some() {
        let detail = String::from_utf8_lossy(&attempt.2).to_string();
        let low = detail.to_lowercase();
        if low.contains("replaces") || low.contains("ari") {
            let _ = core.emit("acme.ari_rejected", "acme", json!({
                "ca": req.ca, "domains": req.domains, "detail": detail.trim(),
            })).await;
            if let Some(obj) = order_payload.as_object_mut() { obj.remove("replaces"); }
            attempt = acme.post(&order_url, order_payload.clone()).await?;
        }
    }
    let (status, headers, body) = attempt;
    if status >= 300 {
        let msg = String::from_utf8_lossy(&body).to_string();
        let _ = core.emit("acme.order_failed", "acme", json!({"ca": req.ca, "domains": req.domains, "error": msg})).await;
        return Err(AppError::bad_gateway(format!("ACME newOrder failed ({status}): {msg}")));
    }
    let order_location = headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let order: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let authz_urls: Vec<String> = order.get("authorizations").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let finalize_url = order.get("finalize").and_then(|v| v.as_str()).unwrap_or("").to_string();

    // Two phases, because a wildcard request and its base domain share a single
    // `_acme-challenge.<domain>` owner name and need two different TXT values
    // side by side. Presenting one, validating it, then presenting the other
    // lets the second write race the first validation — which is exactly how a
    // "*.x + x" order ends up with an invalid challenge. So: publish every
    // record first, confirm them all, then trigger the challenges.
    struct Pending { full_domain: String, owner: String, expected: String, challenge_url: String }
    let mut pending: Vec<Pending> = Vec::new();

    for authz_url in &authz_urls {
        let authz = acme.get(authz_url).await?;
        let domain = authz.get("identifier").and_then(|v| v.get("value")).and_then(|v| v.as_str())
            .unwrap_or("").to_string();
        let wildcard = authz.get("wildcard").and_then(|v| v.as_bool()).unwrap_or(false);
        let full_domain = if wildcard { format!("*.{domain}") } else { domain.clone() };
        let authz_status = authz.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if domain.is_empty() {
            // An authorization without an identifier means the CA answered with
            // something else entirely; say so instead of blaming dns-01.
            let mut snippet = authz.to_string();
            snippet.truncate(snippet.char_indices().nth(200).map(|(i, _)| i).unwrap_or(snippet.len()));
            return Err(AppError::bad_gateway(format!(
                "the CA returned an authorization without an identifier (status {authz_status:?}): {snippet}")));
        }
        // A reused authorization is already done. Its `challenges` array only
        // carries the method that validated it, so looking for dns-01 here
        // would fail on certificates that were first validated over HTTP.
        if authz_status == "valid" {
            let _ = core.emit("acme.authz_reused", "acme", json!({ "domain": full_domain })).await;
            continue;
        }
        if authz_status != "pending" {
            return Err(AppError::bad_gateway(format!(
                "authorization for {full_domain} is {authz_status}; the CA will not accept a new \
                 challenge for it. Wait for it to expire or use another account.")));
        }
        let challenges: Vec<Value> = authz.get("challenges").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let offered: Vec<&str> = challenges.iter()
            .filter_map(|c| c.get("type").and_then(|t| t.as_str())).collect();
        let challenge = challenges.iter()
            .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("dns-01"))
            .cloned()
            .ok_or_else(|| AppError::bad_gateway(format!(
                "the CA did not offer a dns-01 challenge for {full_domain} (authorization {authz_status}, offered: {})",
                if offered.is_empty() { "nothing".to_string() } else { offered.join(", ") })))?;
        let token = challenge.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let challenge_url = challenge.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if challenge.get("status").and_then(|v| v.as_str()) == Some("valid") { continue; }
        let key_auth = format!("{token}.{}", acme.key.thumbprint);
        let expected = crate::dns::challenge_txt_value(&key_auth);
        crate::dns::set_record(core, &req.dns_access, &full_domain, &token, &key_auth, "present").await?;
        cleanup_targets.push((full_domain.clone(), token.clone(), key_auth.clone()));
        pending.push(Pending {
            owner: crate::dns::challenge_name(&full_domain),
            full_domain, expected, challenge_url,
        });
    }

    // Phase 1b: prove every value is readable before a CA is asked to look.
    // This check has to be able to stop the issuance: asking the CA while the
    // name is still NXDOMAIN burns a failed validation, hides the real reason
    // behind "DNS problem: NXDOMAIN", and — with `app` + `*.app` orders — the
    // two owner names are the same record, so a stale answer is easy to get.
    if !req.skip_check {
        let budget = if req.max_wait < 10 { 30 } else { req.max_wait.min(300) };
        for p in &pending {
            let (confirmed, how) = crate::dns::confirm_txt(core, &req.dns_access, &p.full_domain,
                &p.expected, &req.nameservers, budget).await;
            let _ = core.emit("dns.propagated", "acme", json!({
                "fqdn": p.owner, "domain": p.full_domain, "confirmed": confirmed, "via": how
            })).await;
            if !confirmed {
                let _ = core.emit("dns.not_propagated", "acme", json!({
                    "fqdn": p.owner, "domain": p.full_domain, "expected": p.expected, "detail": how,
                })).await;
                return Err(AppError::bad_gateway(format!(
                    "not asking the CA to validate {}: its TXT record at {} is not resolvable ({how}). \
                     The record was written and will be removed. Check that the zone is served by the \
                     provider's nameservers, or point `nameservers` at a resolver that can see it; set \
                     `skip_check` only if the value is published by some other means.",
                    p.full_domain, p.owner)));
            }
        }
    } else {
        acme.wait(req.max_wait.min(5)).await;
    }

    // Phase 2: trigger, then poll each challenge to a verdict.
    for p in &pending {
        let (s, _, b) = acme.post(&p.challenge_url, json!({})).await?;
        if s >= 300 { return Err(AppError::bad_gateway(format!("challenge response failed ({s}): {}", String::from_utf8_lossy(&b)))); }
        for _ in 0..30 {
            let state = acme.get(&p.challenge_url).await?;
            match state.get("status").and_then(|v| v.as_str()).unwrap_or("") {
                "valid" => break,
                "invalid" => {
                    // The CA explains itself here; without this the operator only
                    // learns "invalid" and has no thread to pull.
                    let detail = state.get("error").map(|e| {
                        let mut s = e.to_string();
                        s.truncate(s.char_indices().nth(400).map(|(i, _)| i).unwrap_or(s.len()));
                        s
                    }).unwrap_or_else(|| "no detail supplied".into());
                    let _ = core.emit("acme.challenge_invalid", "acme", json!({
                        "domain": p.full_domain, "owner": p.owner, "error": detail,
                    })).await;
                    return Err(AppError::bad_gateway(format!(
                        "DNS-01 challenge invalid for {}: {detail}\n\
                         expected TXT {expected} at {owner}",
                        p.full_domain, expected = p.expected, owner = p.owner)));
                }
                _ => acme.wait(2).await,
            }
        }
    }

    // Wait for the order to become ready.
    for _ in 0..30 {
        let o = acme.get(&order_location).await?;
        match o.get("status").and_then(|v| v.as_str()).unwrap_or("") {
            "ready" => break,
            "invalid" => return Err(AppError::bad_gateway("ACME order became invalid")),
            _ => acme.wait(2).await,
        }
    }

    let (csr_pem, key_pem) = crate::crypto::generate_csr(&req.domains, &req.algorithm)?;
    let csr_der = pem_to_der(&csr_pem, Some("CERTIFICATE REQUEST"))?;
    let (s, _, b) = acme.post(&finalize_url, json!({ "csr": b64url(&csr_der) })).await?;
    if s >= 300 { return Err(AppError::bad_gateway(format!("finalize failed ({s}): {}", String::from_utf8_lossy(&b)))); }

    let mut cert_url = String::new();
    for _ in 0..(req.certificate_timeout.max(10) / 2) {
        let o = acme.get(&order_location).await?;
        match o.get("status").and_then(|v| v.as_str()).unwrap_or("") {
            "valid" => { cert_url = o.get("certificate").and_then(|v| v.as_str()).unwrap_or("").to_string(); break; }
            "invalid" => return Err(AppError::bad_gateway("ACME order invalid after finalize")),
            _ => acme.wait(2).await,
        }
    }
    if cert_url.is_empty() { return Err(AppError::bad_gateway("timed out waiting for certificate")); }
    let resp = acme.client.post(&cert_url)
        .header("Content-Type", "application/jose+json")
        .body(serde_json::to_vec(&acme.key.sign(&json!({"alg":"ES256"}), &Value::Null, Some(&acme.kid), &acme.nonce, &cert_url)?)?)
        .send().await?;
    if !resp.status().is_success() {
        // Some CAs accept a plain GET for the certificate URL.
        let plain = acme.client.get(&cert_url).send().await?.text().await?;
        if !plain.contains("BEGIN CERTIFICATE") {
            return Err(AppError::bad_gateway("certificate download failed"));
        }
        return split_chain(plain, req, key_pem, account.id, renewal, core, std::mem::take(cleanup_targets)).await;
    }
    let chain = resp.text().await?;
    split_chain(chain, req, key_pem, account.id, renewal, core, std::mem::take(cleanup_targets)).await
}

#[allow(clippy::too_many_arguments)]
async fn split_chain(
    chain: String, req: IssueRequest, key_pem: String, account_id: i64,
    renewal: Value, core: &Shared, cleanup: Vec<(String, String, String)>,
) -> Result<IssueResult> {
    let blocks: Vec<String> = {
        let mut out = Vec::new(); let mut cur = String::new(); let mut inside = false;
        for line in chain.lines() {
            if line.contains("BEGIN CERTIFICATE") { inside = true; cur.clear(); }
            if inside { cur.push_str(line); cur.push('\n'); }
            if line.contains("END CERTIFICATE") { inside = false; out.push(cur.trim().to_string()); }
        }
        out
    };
    if blocks.is_empty() { return Err(AppError::bad_gateway("certificate response contained no PEM")); }
    for (domain, token, key_auth) in &cleanup {
        let _ = crate::dns::set_record(core, &req.dns_access, domain, token, key_auth, "cleanup").await;
    }
    let cert_pem = blocks[0].clone();
    let issuer_pem = blocks[1..].join("\n");
    Ok(IssueResult {
        cert_pem, key_pem, issuer_pem, ca: req.ca.clone(), domains: req.domains.clone(),
        account_id, renewal_info: renewal,
    })
}

/// Compute the RFC 9773 ARI certID: `base64url(AKI)` `.` `base64url(serial)`.
///
/// Both halves are the raw DER bytes — the Authority Key Identifier extension
/// value and the INTEGER contents of the serial. A CA looks the result up among
/// the certificates it issued, so anything else (a hash of the DER prefix, or
/// the hex spelling of the serial) is rejected with "path contained an
/// Authority Key Identifier that did not match a known issuer".
pub fn ari_cert_id(cert_pem: &str) -> Result<String> {
    let der = pem_to_der(cert_pem, Some("CERTIFICATE"))?;
    let (_, x) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| AppError::bad_request(format!("cannot parse certificate: {e}")))?;
    // x509-parser exposes the key identifier through the parsed extension, not
    // as a method on the certificate.
    let aki = x.extensions().iter().find_map(|e| match e.parsed_extension() {
        x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(a) => a.key_identifier.as_ref().map(|k| k.0),
        _ => None,
    }).ok_or_else(|| AppError::bad_request("certificate carries no Authority Key Identifier"))?;
    Ok(format!("{}.{}", b64url(aki), b64url(&x.tbs_certificate.serial.to_bytes_be())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_domains_keep_their_prefix() {
        // RFC 8555 §7.1.3: a wildcard identifier in newOrder carries "*.".
        let out = normalise_domains(&["app.iman.us.ci".into(), "*.app.iman.us.ci".into()]);
        assert_eq!(out, vec!["app.iman.us.ci", "*.app.iman.us.ci"]);
    }

    #[test]
    fn duplicate_and_trailing_dot_domains_collapse() {
        let out = normalise_domains(&[
            "example.com".into(), "example.com.".into(), " Example.com ".into(), "www.example.com".into(),
        ]);
        assert_eq!(out, vec!["example.com", "Example.com", "www.example.com"]);
    }

    #[test]
    fn problem_detail_prefers_the_acme_detail_field() {
        let body = r#"{"type":"urn:ietf:params:acme:error:malformed","detail":"Domain name appears twice"}"#;
        assert_eq!(problem_detail(body), "Domain name appears twice");
        assert_eq!(problem_detail("plain text body"), "plain text body");
    }
}
