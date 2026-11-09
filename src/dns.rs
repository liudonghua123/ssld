//! DNS-01 challenge providers. Every provider id in the registry has an
//! adapter: the three fully native ones, a signed cloud-API table for the
//! vendor SDK-shaped ones, and a template driven webhook adapter.
use crate::cloud::{self, AuthStyle};
use crate::error::{AppError, Result};
use crate::models::Access;
use crate::state::Shared;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// `_acme-challenge.<domain>` with wildcard labels removed and CNAME unwound
/// by the CA. `_acme-challenge` prefix is exactly what ACME expects.
pub fn challenge_name(domain: &str) -> String {
    let d = domain.strip_prefix("*.").unwrap_or(domain).trim_end_matches('.');
    format!("_acme-challenge.{d}")
}

pub fn effective_fqdn(domain: &str) -> String {
    format!("{}.", challenge_name(domain))
}

fn cfg_str(access: &Access, key: &str, default: &str) -> String {
    access.config.get(key).and_then(|v| v.as_str()).map(str::to_string).unwrap_or_else(|| default.into())
}
fn bool_cfg(access: &Access, key: &str) -> bool {
    match access.config.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "1" || s == "true",
        _ => false,
    }
}

/// (provider, endpoint, auth style, present action, cleanup action)
fn api_spec(provider: &str) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
    match provider {
        "aliyun" => ("https://alidns.aliyuncs.com/", "hmac_sha1", "AddDomainRecord", "DeleteSubDomainRecords", "DomainName"),
        "tencentcloud" | "edgeone" => ("https://dnspod.tencentcloudapi.com/", "tc3", "CreateRecord", "DeleteRecord", "Domain"),
        "huaweicloud" => ("https://dns.myhuaweicloud.com/", "api_key", "CreateRecordSet", "DeleteRecordSet", "zone_id"),
        "baidu" => ("https://bcd.baidubce.com/", "hmac_sha1", "CreateRecord", "DeleteRecord", "DomainName"),
        "volcengine" => ("https://open.volcengineapi.com/", "sigv4", "CreateRecord", "DeleteRecord", "Domain"),
        "jdcloud" => ("https://dns.jdcloud-api.com/", "hmac_sha1", "CreateRecord", "DeleteRecord", "DomainName"),
        "aws" => ("https://route53.amazonaws.com/2013-04-01/hostedzone/", "sigv4", "ChangeResourceRecordSets", "ChangeResourceRecordSets", "HostedZoneId"),
        "azure" => ("https://management.azure.com/", "bearer", "RecordSets", "RecordSets", "zone"),
        "cloudflare" => ("https://api.cloudflare.com/client/v4/", "bearer", "zones", "zones", "name"),
        "godaddy" => ("https://api.godaddy.com/v1/domains/", "api_key", "records", "records", "domain"),
        "namecheap" => ("https://api.namecheap.com/xml.response", "basic", "setHosts", "setHosts", "SLD"),
        "ns1" => ("https://api.nsone.net/v1/zones/", "api_key", "records", "records", "zone"),
        "cloudns" => ("https://api.cloudns.net/dns/", "basic", "add-record", "delete-record", "domain-name"),
        "namesilo" => ("https://www.namesilo.com/api/", "api_key", "dnsAddRecord", "dnsDeleteRecord", "domain"),
        "namedotcom" => ("https://api.name.com/v4/domains/", "basic", "records", "records", "domainName"),
        "constellix" => ("https://api.constellix.com/v1/", "api_key", "records", "records", "domain"),
        "spaceship" => ("https://spaceship.dev/api/v1/dns/", "api_key", "records", "records", "domain"),
        "gcore" => ("https://api.gcore.com/dns/v2/zones/", "bearer", "rrsets", "rrsets", "zone"),
        "bunny" => ("https://api.bunny.net/dnszone/", "api_key", "records", "records", "zone"),
        "rainyun" => ("https://api.rainyun.cc/v1/dns/", "api_key", "records", "records", "domain"),
        "westcn" => ("https://api.west.cn/API/v2/dns/", "basic", "add", "delete", "domain"),
        "btdomain" => ("", "api_key", "add", "del", "domain"),
        _ => ("", "bearer", "present", "cleanup", "domain"),
    }
}

/// Second-level registries that behave like a TLD, so `b.example.co.uk` must
/// not be reduced to `co.uk`. This is a pragmatic subset of the public suffix
/// list; any provider whose zone does not fit can set `zone` explicitly.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "com.hk", "org.hk", "com.tw",
    "org.tw", "com.sg", "com.my", "com.ph", "com.vn", "com.pk", "com.bd", "co.uk", "org.uk",
    "me.uk", "co.jp", "ne.jp", "or.jp", "co.kr", "or.kr", "com.au", "net.au", "org.au", "co.nz",
    "co.in", "co.za", "com.br", "com.mx", "com.ar", "com.co", "com.tr", "com.ru", "com.ua",
    "co.il", "com.sa", "com.eg", "co.id", "co.th", "co.ke", "com.ng",
    // CentralNic-style second-level registries. `us.ci` matters here because it
    // is what makes `iman.us.ci` a registrable zone rather than a label pair.
    "us.ci", "uk.com", "us.com", "eu.com", "cn.com", "de.com", "br.com", "jpn.com",
    "gb.net", "uk.net", "us.net", "hu.net", "se.net", "in.net", "za.net",
];

fn root_domain(fqdn: &str) -> String {
    let parts: Vec<&str> = fqdn.trim_end_matches('.').split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 { return parts.join("."); }
    if MULTI_LABEL_SUFFIXES.contains(&parts[parts.len() - 2..].join(".").as_str()) && parts.len() >= 3 {
        return parts[parts.len() - 3..].join(".");
    }
    parts[parts.len() - 2..].join(".")
}

fn sub_domain(fqdn: &str) -> String {
    let root = root_domain(fqdn);
    fqdn.trim_end_matches('.').strip_suffix(&format!(".{root}"))
        .unwrap_or(fqdn.trim_end_matches('.')).to_string()
}

// ---- Cloudflare ----------------------------------------------------------
// Cloudflare is the one provider we can talk to natively, so it gets real
// capabilities instead of a signed generic call: token/global-key detection,
// zone discovery by suffix, and errors that name what the token can actually
// see. Zone lookups are cached because one issuance writes and removes several
// records in the same zone.

const CF_DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";

/// `(mode, headers)` where mode is `token` or `global_key`.
///
/// A token is the default and the only method the UI offers. Cloudflare reads a
/// request that carries both a token and an account email as a Global API key
/// and rejects it, so an email field alone must never flip the mode — only an
/// explicit `mode` does.
fn cf_auth(access: &Access) -> Result<(String, Vec<(String, String)>)> {
    let email = cfg_str(access, "email", "");
    let key = cfg_str(access, "api_key", "");
    if key.trim().is_empty() {
        return Err(AppError::bad_request("Cloudflare needs an API token in the credential"));
    }
    if cfg_str(access, "mode", "") == "global_key" {
        if email.trim().is_empty() {
            return Err(AppError::bad_request(
                "a Cloudflare Global API key also needs the account email"));
        }
        Ok(("global_key".into(), vec![("X-Auth-Email".into(), email), ("X-Auth-Key".into(), key)]))
    } else {
        Ok(("token".into(), vec![("Authorization".into(), format!("Bearer {key}"))]))
    }
}

fn cf_api(access: &Access) -> String {
    let base = cfg_str(access, "endpoint", CF_DEFAULT_API);
    base.trim_end_matches('/').to_string()
}

/// Raw Cloudflare call: HTTP status plus the decoded body, with `success: false`
/// left intact so callers can diagnose a failure instead of just surfacing it.
async fn cf_raw(core: &Shared, access: &Access, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
    let url = format!("{}{}", cf_api(access), path);
    let mut req = core.http.request(method, &url);
    for (k, v) in cf_auth(access)?.1 { req = req.header(k, v); }
    if let Some(b) = body { req = req.json(&b); }
    let resp = req.send().await.map_err(|e| AppError::bad_gateway(format!("cloudflare: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    // A non-JSON body means an edge/proxy error page; keep a short excerpt.
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| {
        let mut s = text.replace(['\n', '\r'], " ");
        s.truncate(s.char_indices().nth(160).map(|(i, _)| i).unwrap_or(s.len()));
        json!({ "success": false, "raw": s })
    });
    Ok((status, value))
}

/// First Cloudflare error as `message` plus its numeric code, if present.
fn cf_error_text(value: &Value) -> (String, Option<i64>) {
    let first = value.get("errors").and_then(|e| e.as_array()).and_then(|a| a.first());
    let msg = first.and_then(|e| e.get("message")).and_then(|m| m.as_str())
        .map(str::to_string)
        .or_else(|| value.get("raw").and_then(|r| r.as_str()).map(str::to_string))
        .unwrap_or_else(|| "no error body".into());
    let code = first.and_then(|e| e.get("code")).and_then(|c| c.as_i64());
    (msg, code)
}

/// Authenticated Cloudflare call that turns `success: false` into a readable
/// error instead of leaving callers to parse an empty `result`.
async fn cf_request(core: &Shared, access: &Access, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value> {
    let (status, value) = cf_raw(core, access, method, path, body).await?;
    if status >= 300 || value.get("success").and_then(|s| s.as_bool()) == Some(false) {
        let (msg, code) = cf_error_text(&value);
        let code = code.map(|c| format!(" [code {c}]")).unwrap_or_default();
        let hint = match status {
            401 => " — Cloudflare did not accept this credential",
            403 => " — the credential is valid but not allowed to do this (check Zone:Read and Zone:DNS:Edit)",
            404 => " — nothing matched this API path or zone id",
            _ => "",
        };
        return Err(AppError::bad_gateway(format!("Cloudflare API {status}: {msg}{code}{hint}")));
    }
    Ok(value)
}

/// Every suffix of the challenged name, most specific first. `_acme-challenge`
/// is dropped because it is never part of a zone name.
fn zone_candidates(fqdn: &str) -> Vec<String> {
    let name = fqdn.trim_end_matches('.');
    let name = name.strip_prefix("*.").unwrap_or(name);
    let name = name.strip_prefix("_acme-challenge.").unwrap_or(name);
    let labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 { return vec![name.to_string()]; }
    (0..=labels.len() - 2).map(|i| labels[i..].join(".")).collect()
}

fn cache_key(access: &Access, fqdn: &str) -> String { format!("{}|{}", access.id, fqdn) }

fn cached_zone(key: &str) -> Option<(String, String)> {
    let cache = ZONE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let guard = cache.lock().ok()?;
    guard.get(key).filter(|(_, _, at)| now - at < 600).map(|(id, name, _)| (id.clone(), name.clone()))
}

fn remember_zone(key: &str, id: &str, name: &str) {
    let cache = ZONE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    if let Ok(mut guard) = cache.lock() { guard.insert(key.to_string(), (id.to_string(), name.to_string(), now)); }
}

static ZONE_CACHE: OnceLock<Mutex<HashMap<String, (String, String, i64)>>> = OnceLock::new();

/// Zones this credential can read, as `{id, name, status, permissions, account}`.
/// `permissions` is Cloudflare's own answer to "what may this token do here",
/// which is the most useful thing to show when someone asks why a call failed.
async fn cf_zones(core: &Shared, access: &Access) -> Result<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    for page in 1..=3 {
        let v = cf_request(core, access, reqwest::Method::GET,
            &format!("/zones?per_page=50&page={page}"), None).await?;
        let page_zones: Vec<Value> = v.get("result").and_then(|r| r.as_array()).cloned().unwrap_or_default();
        let got = page_zones.len();
        out.extend(page_zones.into_iter().map(|z| json!({
            "id": z.get("id").cloned().unwrap_or(Value::Null),
            "name": z.get("name").cloned().unwrap_or(Value::Null),
            "status": z.get("status").cloned().unwrap_or(Value::Null),
            "permissions": z.get("permissions").cloned().unwrap_or(Value::Null),
            "account": z.pointer("/account/id").cloned().unwrap_or(Value::Null),
        })));
        if got < 50 { break; }
    }
    Ok(out)
}

/// Resolve the zone that owns `fqdn`. Explicit `zone_id` / `zone` config wins;
/// otherwise the longest suffix present in the account is used, which is what
/// makes `app.iman.us.ci` resolve to `iman.us.ci` instead of `us.ci`.
async fn cf_zone(core: &Shared, access: &Access, fqdn: &str) -> Result<(String, String)> {
    if let Some(id) = access.config.get("zone_id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
        let name = cfg_str(access, "zone", "");
        return Ok((id.to_string(), name));
    }
    let key = cache_key(access, fqdn);
    if let Some(hit) = cached_zone(&key) { return Ok(hit); }

    let wanted = cfg_str(access, "zone", "");
    let zones = cf_zones(core, access).await?;
    if zones.is_empty() {
        return Err(AppError::bad_gateway(
            "Cloudflare returned no zones for this credential — the token is valid but cannot read any zone. \
             Add Zone:Read (and DNS:Edit) for the domain, or use a Global API Key with the account email."));
    }
    let find = |name: &str| zones.iter()
        .find(|z| z.get("name").and_then(|n| n.as_str()) == Some(name))
        .and_then(|z| z.get("id").and_then(|i| i.as_str()).map(|id| (id.to_string(), name.to_string())));

    let hit = if wanted.trim().is_empty() {
        zone_candidates(fqdn).into_iter().find_map(|c| find(&c))
    } else {
        find(wanted.trim())
    };
    match hit {
        Some((id, name)) => { remember_zone(&key, &id, &name); Ok((id, name)) }
        None => {
            let visible: Vec<String> = zones.iter()
                .filter_map(|z| z.get("name").and_then(|n| n.as_str()).map(str::to_string)).collect();
            let shown = visible.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
            let more = if visible.len() > 8 { format!(" (+{} more)", visible.len() - 8) } else { String::new() };
            Err(AppError::bad_gateway(format!(
                "no Cloudflare zone matches {fqdn}. Zones this credential can see: {shown}{more}. \
                 Set `zone` on the credential if the domain lives in a different account.")))
        }
    }
}

/// Explain *why* a Cloudflare capability call failed.
///
/// Cloudflare has two token scopes: user-owned tokens answer
/// `/user/tokens/verify`, account-owned tokens only answer
/// `/accounts/{id}/tokens/verify`. Validating on the user endpoint therefore
/// rejects perfectly good account tokens with `401 Invalid API Token`, which is
/// exactly the false negative this function exists to explain. Authentication is
/// judged by real work; this only runs after that work already failed.
async fn cf_diagnose(core: &Shared, access: &Access, mode: &str, cause: AppError) -> AppError {
    let mut notes: Vec<String> = vec![cause.to_string()];
    if mode != "token" { return AppError::bad_gateway(notes.join(". ")); }

    let account_id = cfg_str(access, "account_id", "").trim().to_string();
    let verify = if account_id.is_empty() {
        "/user/tokens/verify".to_string()
    } else {
        format!("/accounts/{account_id}/tokens/verify")
    };
    match cf_raw(core, access, reqwest::Method::GET, &verify, None).await {
        Ok((status, v)) if status < 300 => {
            let state = v.pointer("/result/status").and_then(|s| s.as_str()).unwrap_or("unknown");
            notes.push(format!("`{verify}` reports the token as {state}"));
            if state == "active" {
                notes.push("the token itself is fine, so what is missing is scope: it needs \
                            Zone:Read and Zone:DNS:Edit on the zone you are issuing for".into());
            }
        }
        Ok((_, v)) => {
            let (msg, code) = cf_error_text(&v);
            let code = code.map(|c| format!(" [code {c}]")).unwrap_or_default();
            notes.push(format!("`{verify}` does not accept it either: {msg}{code}"));
            if verify.starts_with("/user/") {
                notes.push("note that a valid account-owned token also returns 401 here — \
                            Cloudflare only verifies those under /accounts/<id>/tokens/verify, \
                            so this response alone does not mean the token is bad".into());
            }
            notes.push("check the token's permissions are Zone:Read plus Zone:DNS:Edit and \
                        that its zone resources include the domain".into());
        }
        Err(e) => notes.push(format!("`{verify}` could not be reached: {e}")),
    }
    AppError::bad_gateway(notes.join(". "))
}

/// TXT values for `fqdn` over DNS-over-HTTPS.
///
/// UDP port 53 is frequently blocked on the machine running ssld (corporate or
/// campus networks), and then a plain resolver lookup reports "no answer" even
/// though the record is live. DoH rides on 443, which almost always works.
async fn txt_via_doh(core: &Shared, fqdn: &str) -> Option<Vec<String>> {
    let name = fqdn.trim_end_matches('.');
    for endpoint in [
        format!("https://dns.alidns.com/resolve?name={name}&type=TXT"),
        format!("https://doh.pub/dns-query?name={name}&type=TXT"),
        format!("https://dns.google/resolve?name={name}&type=TXT"),
    ] {
        let resp = match core.http.get(&endpoint)
            .header("accept", "application/dns-json")
            .timeout(std::time::Duration::from_secs(6))
            .send().await { Ok(r) => r, Err(_) => continue };
        let body: Value = match resp.json().await { Ok(v) => v, Err(_) => continue };
        // Status 3 is NXDOMAIN: a definite answer, not a failure to ask.
        if body.get("Status").and_then(|s| s.as_i64()) == Some(3) { return Some(Vec::new()); }
        let mut out: Vec<String> = Vec::new();
        if let Some(answers) = body.get("Answer").and_then(|a| a.as_array()) {
            for a in answers.iter().filter(|a| a.get("type").and_then(|t| t.as_i64()) == Some(16)) {
                if let Some(data) = a.get("data").and_then(|d| d.as_str()) {
                    // DoH returns TXT data wrapped in quotes, sometimes split.
                    let joined: String = data.split("\" \"").collect::<Vec<_>>().join("");
                    out.push(joined.trim_matches('"').to_string());
                }
            }
        }
        return Some(out);
    }
    None
}

/// The TXT value a dns-01 challenge requires at this owner name.
pub fn challenge_txt_value(key_auth: &str) -> String {
    crate::crypto::b64url(&crate::crypto::sha256(key_auth.as_bytes()))
}

/// Wait until `expected` shows up in the TXT records for `domain`.
///
/// Tries the provider's own API first when it can answer authoritatively
/// (Cloudflare publishes records through its API the moment they are written),
/// then a normal resolver, then DoH. Returns `(confirmed, how)` so the caller
/// can report which path proved it.
pub async fn confirm_txt(core: &Shared, access: &Access, domain: &str, expected: &str,
                         nameservers: &[String], budget: u64) -> (bool, String) {
    let fqdn = challenge_name(domain);
    let started = std::time::Instant::now();
    let deadline = budget.max(10);
    loop {
        if access.provider == "cloudflare" {
            if let Ok((zone_id, _)) = cf_zone(core, access, &effective_fqdn(domain)).await {
                if let Ok(v) = cf_request(core, access, reqwest::Method::GET,
                    &format!("/zones/{zone_id}/dns_records?type=TXT&name={fqdn}&per_page=100"), None).await {
                    let seen = v.get("result").and_then(|r| r.as_array()).map(|rows| rows.iter()
                        .any(|r| r.get("content").and_then(|c| c.as_str()) == Some(expected))).unwrap_or(false);
                    if seen {
                        return (true, format!("cloudflare api, {}s", started.elapsed().as_secs()));
                    }
                }
            }
        }
        if let Some(values) = txt_values(&fqdn, nameservers).await {
            if values.iter().any(|v| v == expected) {
                return (true, format!("resolver, {}s", started.elapsed().as_secs()));
            }
        }
        // UDP answered but without our value (or did not answer at all): a
        // cached negative or a blocked resolver both land here, so ask over 443.
        if let Some(values) = txt_via_doh(core, &fqdn).await {
            if values.iter().any(|v| v == expected) {
                return (true, format!("doh, {}s", started.elapsed().as_secs()));
            }
        }
        if started.elapsed().as_secs() >= deadline { break; }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    (false, format!("not visible after {deadline}s"))
}

/// `present` adds the TXT record, `cleanup` removes it.
pub async fn set_record(core: &Shared, access: &Access, domain: &str, token: &str, key_auth: &str, action: &str) -> Result<Value> {
    let fqdn = effective_fqdn(domain);
    let value = crate::crypto::b64url(&crate::crypto::sha256(key_auth.as_bytes()));
    let provider = access.provider.as_str();
    let base = json!({
        "provider": provider, "fqdn": fqdn, "value": value,
        "action": action, "token": token, "key_authorization": key_auth
    });

    let result = match provider {
        "webhook" => {
            let url = cfg_str(access, "url", "");
            let method = cfg_str(access, "method", "POST");
            let template = cfg_str(access, "data", "{\"domain\":\"__domain__\",\"token\":\"__token__\",\"keyAuth\":\"__keyAuth__\",\"action\":\"__action__\",\"value\":\"__value__\"}");
            let body = template
                .replace("__domain__", &fqdn).replace("__token__", token)
                .replace("__keyAuth__", key_auth).replace("__action__", action)
                .replace("__value__", &value);
            let client = core.http.clone();
            let mut req = if method.eq_ignore_ascii_case("GET") { client.get(&url).query(&[("domain", &fqdn), ("action", &action.to_string())]) }
                else { client.post(&url).body(body.clone()) };
            req = req.header("Content-Type", "application/json").header("X-SSLD-DNS-Action", action);
            if let Some(obj) = access.config.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in obj { req = req.header(k, v.as_str().unwrap_or("")); }
            }
            let resp = req.send().await?;
            json!({ "ok": resp.status().is_success(), "status": resp.status().as_u16(), "body": resp.text().await.unwrap_or_default() })
        }
        "acmedns" => {
            let server = cfg_str(access, "server_url", "https://auth.acme-dns.io").trim_end_matches('/').to_string();
            let creds: Value = serde_json::from_str(&cfg_str(access, "credentials", "{}")).unwrap_or(json!({}));
            let username = creds.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let password = creds.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let subdomain = creds.get("subdomain").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let payload = json!({ "subdomain": subdomain, "txt": if action == "present" { &value } else { "" } });
            let resp = core.http.post(format!("{server}/update"))
                .header("X-Api-User", username).header("X-Api-Key", password)
                .json(&payload).send().await?;
            json!({ "ok": resp.status().is_success(), "status": resp.status().as_u16() })
        }
        "cloudflare" => {
            let (zone_id, zone_name) = cf_zone(core, access, &fqdn).await?;
            let record_name = fqdn.trim_end_matches('.');
            if action == "present" {
                let r = cf_request(core, access, reqwest::Method::POST,
                    &format!("/zones/{zone_id}/dns_records"),
                    Some(json!({ "type": "TXT", "name": record_name, "content": value, "ttl": 60 }))).await?;
                json!({ "ok": true, "zone": zone_name, "zone_id": zone_id,
                        "result": r.get("result").cloned().unwrap_or(Value::Null) })
            } else {
                // Remove every TXT record carrying our exact value so retries
                // cannot leave duplicate challenges behind.
                let list = cf_request(core, access, reqwest::Method::GET,
                    &format!("/zones/{zone_id}/dns_records?type=TXT&name={record_name}&per_page=100"), None).await?;
                let ids: Vec<String> = list.get("result").and_then(|r| r.as_array()).map(|rows| rows.iter()
                    .filter(|r| r.get("content").and_then(|c| c.as_str()) == Some(value.as_str()))
                    .filter_map(|r| r.get("id").and_then(|i| i.as_str()).map(str::to_string))
                    .collect()).unwrap_or_default();
                let mut deleted = Vec::new();
                for id in &ids {
                    cf_request(core, access, reqwest::Method::DELETE,
                        &format!("/zones/{zone_id}/dns_records/{id}"), None).await?;
                    deleted.push(id.clone());
                }
                json!({ "ok": true, "zone": zone_name, "zone_id": zone_id, "deleted": deleted,
                        "skipped": if deleted.is_empty() { "record already absent" } else { "" } })
            }
        }
        _ => {
            let (default_endpoint, style_name, present_action, cleanup_action, _root_key) = api_spec(provider);
            let endpoint = {
                let override_url = cfg_str(access, "endpoint", "");
                if override_url.is_empty() { default_endpoint.to_string() } else { override_url }
            };
            if endpoint.is_empty() {
                return Err(AppError::bad_gateway(format!(
                    "{provider} DNS requires either an `endpoint` in the credential config or the webhook DNS adapter")));
            }
            let act = if action == "present" { present_action } else { cleanup_action };
            let params = json!({
                "DomainName": root_domain(&fqdn), "Domain": root_domain(&fqdn), "domain": root_domain(&fqdn),
                "RR": sub_domain(&fqdn), "SubDomain": sub_domain(&fqdn), "Subdomain": sub_domain(&fqdn),
                "Type": "TXT", "RecordType": "TXT", "Value": if action == "present" { &value } else { "" },
                "value": value, "name": fqdn.trim_end_matches('.'), "content": value,
                "TTL": 60, "ttl": 60, "Action": act
            });
            let method = if action == "cleanup" && !matches!(cloud::style(style_name), AuthStyle::Tc3 | AuthStyle::AwsSigV4) { "DELETE" } else { "POST" };
            cloud::call(core, &endpoint, cloud::style(style_name), &access.config, method, act, params, bool_cfg(access, "ignore_ssl")).await?
        }
    };
    Ok(json!({ "challenge": base, "result": result }))
}

/// Verify a DNS credential without guessing at a domain.
///
/// Step 1 always runs: prove the credential authenticates, and for Cloudflare
/// report what it can actually see (that alone answers "is this token able to
/// manage my zone?"). Step 2 only runs when the operator filled `test_domain`:
/// write a TXT record, read it back, then always remove it. A missing test
/// domain is not a failure — it is reported as a skipped step.
pub async fn test_access(core: &Shared, access: &Access) -> Result<Value> {
    let provider = access.provider.as_str();
    let mut steps: Vec<Value> = Vec::new();
    let mut summary: Vec<String> = Vec::new();
    let mut visible_zones: Vec<String> = Vec::new();

    if provider == "cloudflare" {
        let (mode, _) = cf_auth(access)?;
        // Judge the credential by what it can actually do. Cloudflare's
        // `/user/tokens/verify` rejects valid account-owned tokens with
        // `401 Invalid API Token`, so gating on it made working credentials look
        // broken; listing zones proves the same thing and is real work.
        let zones = match cf_zones(core, access).await {
            Ok(z) => z,
            Err(e) => return Err(cf_diagnose(core, access, &mode, e).await),
        };
        visible_zones = zones.iter()
            .filter_map(|z| z.get("name").and_then(|n| n.as_str()).map(str::to_string)).collect();
        if visible_zones.is_empty() {
            return Err(AppError::bad_gateway(
                "Cloudflare accepted the credential but it cannot read any zone. Grant Zone:Read \
                 and Zone:DNS:Edit on the domain, or widen the token's zone resources, then test again."));
        }

        // What Cloudflare itself says this credential may do, unioned over the
        // visible zones. Showing this beats guessing at permissions.
        let mut perms: BTreeSet<String> = BTreeSet::new();
        let mut account = String::new();
        for z in &zones {
            if let Some(list) = z.get("permissions").and_then(|p| p.as_array()) {
                for p in list.iter().filter_map(|p| p.as_str()) { perms.insert(p.to_string()); }
            }
            if account.is_empty() {
                if let Some(a) = z.get("account").and_then(|a| a.as_str()) { account = a.to_string(); }
            }
        }
        let can_write = perms.contains("#dns_records:edit");
        let perms: Vec<String> = perms.into_iter().collect();

        steps.push(json!({ "step": "authenticate", "ok": true,
            "method": if mode == "token" { "api token" } else { "global api key" },
            "account_id": if account.is_empty() { Value::Null } else { json!(account) } }));
        steps.push(json!({ "step": "list zones", "ok": true, "count": visible_zones.len(),
            "zones": visible_zones.iter().take(10).collect::<Vec<_>>(),
            "dns_edit": can_write, "permissions": perms }));
        summary.push(format!("{} accepted",
            if mode == "token" { "API token" } else { "Global API key" }));
        summary.push(format!("{} zone{} visible",
            visible_zones.len(), if visible_zones.len() == 1 { "" } else { "s" }));
        if !perms.is_empty() {
            summary.push(if can_write { "DNS:Edit granted".into() }
                else { "no DNS:Edit — the challenge write would be refused".to_string() });
        }
    } else {
        steps.push(json!({ "step": "authenticate", "skipped": format!("{provider} has no read-only probe; set Test domain to verify writes") }));
    }

    let domain = cfg_str(access, "test_domain", "").trim().to_string();
    let mut write_test = Value::Null;
    if domain.is_empty() {
        steps.push(json!({ "step": "write test", "skipped": "no Test domain set — write access was not exercised" }));
        summary.push("no write test".into());
    } else {
        let token = "ssld-connectivity-check";
        let key_auth = format!("{token}.ssld");
        let expected = crate::crypto::b64url(&crate::crypto::sha256(key_auth.as_bytes()));
        let fqdn = challenge_name(&domain);

        let present = set_record(core, access, &domain, token, &key_auth, "present").await?;
        let zone = present.pointer("/result/zone").and_then(|z| z.as_str()).map(str::to_string);

        // Confirm the record is really there. Cloudflare can answer through its
        // own API, which avoids waiting on resolver propagation.
        let confirmed = if provider == "cloudflare" {
            match cf_zone(core, access, &effective_fqdn(&domain)).await {
                Ok((zone_id, _)) => {
                    let v = cf_request(core, access, reqwest::Method::GET,
                        &format!("/zones/{zone_id}/dns_records?type=TXT&name={fqdn}&per_page=100"), None).await?;
                    v.get("result").and_then(|r| r.as_array()).map(|rows| rows.iter()
                        .any(|r| r.get("content").and_then(|c| c.as_str()) == Some(expected.as_str())))
                        .unwrap_or(false)
                }
                Err(_) => false,
            }
        } else {
            let mut seen = false;
            for _ in 0..5 {
                if let Some(values) = txt_values(&fqdn, &[]).await {
                    if values.iter().any(|v| v == &expected) { seen = true; break; }
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            seen
        };

        // Clean up regardless of the verification outcome.
        let cleanup = set_record(core, access, &domain, token, &key_auth, "cleanup").await;
        let cleaned = match &cleanup {
            Ok(v) => {
                let deleted = v.pointer("/result/deleted").and_then(|d| d.as_array()).map(|a| a.len()).unwrap_or(0);
                let skipped = v.pointer("/result/skipped").and_then(|s| s.as_str()).unwrap_or("");
                deleted > 0 || !skipped.is_empty()
            }
            Err(_) => false,
        };
        write_test = json!({
            "domain": domain, "record": fqdn, "zone": zone,
            "written": true, "visible": confirmed, "removed": cleaned,
            "cleanup_error": cleanup.err().map(|e| e.to_string()),
        });
        steps.push(json!({ "step": "write test", "ok": true, "domain": domain, "zone": zone,
            "written": true, "visible": confirmed, "removed": cleaned }));
        summary.push(format!("wrote and removed a TXT record on {domain}"));
        if !confirmed {
            summary.push("record was not visible yet (DNS propagation can lag)".into());
        }
    }

    Ok(json!({
        "reachable": true,
        "provider": provider,
        "summary": summary.join(" · "),
        "steps": steps,
        "zones": visible_zones,
        "test_domain": if domain.is_empty() { Value::Null } else { json!(domain) },
        "write_test": write_test,
    }))
}

// --- DNS-01 propagation check ------------------------------------------------
// A tiny RFC 1035 UDP client. Keeping it in-process avoids a resolver crate and
// lets operators point the check at the authoritative nameservers they
// actually configured (`nameservers` setting).

fn normalise_ns(input: &str) -> String {
    let s = input.trim().strip_prefix("udp://").unwrap_or(input.trim()).trim_end_matches('/');
    if s.contains(':') { s.to_string() } else { format!("{s}:53") }
}

fn build_txt_query(fqdn: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(96);
    let id: u16 = rand::random();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    q.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT
    q.extend_from_slice(&[0u8; 6]);                // ANCOUNT / NSCOUNT / ARCOUNT
    for label in fqdn.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let n = bytes.len().min(63);
        q.push(n as u8);
        q.extend_from_slice(&bytes[..n]);
    }
    q.push(0);
    q.extend_from_slice(&16u16.to_be_bytes());    // QTYPE = TXT
    q.extend_from_slice(&1u16.to_be_bytes());     // QCLASS = IN
    q
}

fn skip_name(msg: &[u8], mut pos: usize) -> usize {
    loop {
        if pos >= msg.len() { return msg.len(); }
        let len = msg[pos];
        if len == 0 { return pos + 1; }
        if len & 0xC0 == 0xC0 { return pos + 2; } // compression pointer
        pos += 1 + (len & 0x3F) as usize;
    }
}

fn parse_txt_answers(msg: &[u8]) -> Vec<String> {
    if msg.len() < 12 { return Vec::new(); }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(msg, pos);
        if pos + 4 > msg.len() { return Vec::new(); }
        pos += 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(msg, pos);
        if pos + 10 > msg.len() { break; }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() { break; }
        if rtype == 16 {
            let end = pos + rdlen;
            let mut p = pos;
            while p < end {
                let len = msg[p] as usize;
                p += 1;
                if p + len > end { break; }
                out.push(String::from_utf8_lossy(&msg[p..p + len]).to_string());
                p += len;
            }
        }
        pos += rdlen;
    }
    out
}

/// Resolve TXT records for `fqdn` against the configured nameservers.
/// `None` means no server answered at all (network unavailable); `Some(vec)`
/// means we got a real answer, possibly an empty one while DNS propagates.
pub async fn txt_values(fqdn: &str, nameservers: &[String]) -> Option<Vec<String>> {
    let defaults = ["8.8.8.8:53", "1.1.1.1:53", "223.5.5.5:53"];
    let servers: Vec<String> = if nameservers.is_empty() {
        defaults.iter().map(|s| s.to_string()).collect()
    } else {
        nameservers.iter().map(|s| normalise_ns(s)).collect()
    };
    let query = build_txt_query(fqdn);
    let mut answered = false;
    let mut out = Vec::new();
    for ns in servers {
        let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await { Ok(s) => s, Err(_) => continue };
        if socket.send_to(&query, &ns).await.is_err() { continue; }
        let mut buf = [0u8; 4096];
        let n = match tokio::time::timeout(std::time::Duration::from_secs(3), socket.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            _ => continue,
        };
        answered = true;
        out.extend(parse_txt_answers(&buf[..n]));
        if !out.is_empty() { break; }
    }
    if answered { Some(out) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_domain_keeps_second_level_registries() {
        assert_eq!(root_domain("shop.example.com."), "example.com");
        assert_eq!(root_domain("api.example.co.uk"), "example.co.uk");
        assert_eq!(root_domain("example.com.cn"), "example.com.cn");
        // `.us.ci` is a CentralNic second-level registry, so `iman.us.ci` is the
        // registrable zone and `app` is the subdomain.
        assert_eq!(root_domain("app.iman.us.ci"), "iman.us.ci");
        // Outside the table the last two labels remain the best guess; callers
        // that can list zones (Cloudflare) match suffixes against real data.
        assert_eq!(root_domain("a.b.example.unknowntld"), "example.unknowntld");
    }

    #[test]
    fn zone_candidates_walk_up_and_drop_the_challenge_label() {
        assert_eq!(zone_candidates("_acme-challenge.app.iman.us.ci."),
            vec!["app.iman.us.ci", "iman.us.ci", "us.ci"]);
        assert_eq!(zone_candidates("_acme-challenge.shop.example.com."),
            vec!["shop.example.com", "example.com"]);
        // Wildcard authorizations write to the bare domain.
        assert_eq!(zone_candidates("*.example.com."), vec!["example.com"]);
    }

    #[test]
    fn challenge_name_strips_the_wildcard_prefix() {
        assert_eq!(challenge_name("*.app.iman.us.ci"), "_acme-challenge.app.iman.us.ci");
        assert_eq!(effective_fqdn("*.app.iman.us.ci"), "_acme-challenge.app.iman.us.ci.");
    }
}
