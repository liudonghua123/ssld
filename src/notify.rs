//! Notification channels: SMTP mail, generic webhook, DingTalk, Feishu and
//! WeCom. Placeholders are shared with the webhook subsystem.
//!
//! The field list of every channel lives here rather than in the console, so
//! the form, validation and the API all agree on what a channel needs. A
//! channel that is created with a missing endpoint used to fail only when a
//! workflow tried to notify at 3am, which is the worst possible time to learn
//! that a field was blank.
use crate::error::{AppError, Result};
use crate::models::ReportChannel;
use crate::state::Shared;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

/// One editable field of a notification channel.
#[derive(Clone, Copy)]
pub struct ChannelField {
    pub key: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    /// `text` | `password` | `number` | `textarea` | `json` | `bool` | `select`
    pub input: &'static str,
    pub required: bool,
    /// Allowed values for `select`, comma separated.
    pub options: &'static str,
    pub default: &'static str,
}

const fn f(key: &'static str, label: &'static str, hint: &'static str) -> ChannelField {
    ChannelField { key, label, hint, input: "text", required: true, options: "", default: "" }
}
const fn opt(key: &'static str, label: &'static str, hint: &'static str) -> ChannelField {
    ChannelField { key, label, hint, input: "text", required: false, options: "", default: "" }
}
const fn secret(key: &'static str, label: &'static str, hint: &'static str, required: bool) -> ChannelField {
    ChannelField { key, label, hint, input: "password", required, options: "", default: "" }
}
const fn json_field(key: &'static str, label: &'static str, hint: &'static str) -> ChannelField {
    ChannelField { key, label, hint, input: "json", required: false, options: "", default: "" }
}
const fn toggle(key: &'static str, label: &'static str, hint: &'static str, default: bool) -> ChannelField {
    ChannelField { key, label, hint, input: "bool", required: false, options: "", default: if default { "1" } else { "0" } }
}

const MAIL_FIELDS: &[ChannelField] = &[
    f("smtpHost", "SMTP host", "Hostname only, for example smtp.example.com"),
    ChannelField { hint: "Usually 465 for implicit TLS, 587 for STARTTLS", input: "number", required: true, options: "", default: "465",
        key: "smtpPort", label: "SMTP port" },
    f("sender", "From address", "Must be allowed to send through this server"),
    f("receiver", "To address", "Comma separate for several recipients"),
    opt("username", "Username", "Defaults to the from address"),
    secret("password", "Password or app password", "", true),
    toggle("smtpTLS", "Implicit TLS", "Off sends STARTTLS on the plain port", true),
    toggle("enabled", "Enabled", "A disabled channel is skipped by workflows", true),
];

const WEBHOOK_FIELDS: &[ChannelField] = &[
    f("url", "Endpoint URL", ""),
    ChannelField { key: "method", label: "Method", hint: "", input: "select", required: true,
        options: "POST,PUT,GET", default: "POST" },
    json_field("data", "Body template", "Placeholders: __subject__, __body__, __workflow__, __status__, __timestamp__"),
    json_field("headers", "Extra headers", "JSON object, values may use the same placeholders"),
    toggle("ignore_ssl", "Skip TLS verification", "Only for endpoints with a self-signed certificate", false),
    toggle("enabled", "Enabled", "A disabled channel is skipped by workflows", true),
];

const DINGTALK_FIELDS: &[ChannelField] = &[
    f("webhook", "Webhook URL", ""),
    secret("secret", "Signing secret", "Optional. Required when the robot uses signature verification.", false),
    toggle("enabled", "Enabled", "A disabled channel is skipped by workflows", true),
];

const FEISHU_FIELDS: &[ChannelField] = &[
    f("webhook", "Webhook URL", ""),
    secret("secret", "Signing secret", "Optional. Required when the bot has signature verification.", false),
    toggle("enabled", "Enabled", "A disabled channel is skipped by workflows", true),
];

const WECOM_FIELDS: &[ChannelField] = &[
    f("url", "Webhook URL", ""),
    json_field("data", "Body template", "Placeholders: __subject__, __body__, __workflow__, __status__"),
    toggle("enabled", "Enabled", "A disabled channel is skipped by workflows", true),
];

/// Kinds in the order the console offers them.
pub const KINDS: &[(&str, &str, &[ChannelField])] = &[
    ("mail", "SMTP mail", MAIL_FIELDS),
    ("webhook", "Generic webhook", WEBHOOK_FIELDS),
    ("dingtalk", "DingTalk", DINGTALK_FIELDS),
    ("feishu", "Feishu / Lark", FEISHU_FIELDS),
    ("workwx", "WeCom", WECOM_FIELDS),
];

pub fn fields(kind: &str) -> Option<&'static [ChannelField]> {
    KINDS.iter().find(|(id, _, _)| *id == kind).map(|(_, _, f)| *f)
}

pub fn kind_name(kind: &str) -> &'static str {
    KINDS.iter().find(|(id, _, _)| *id == kind).map(|(_, name, _)| *name).unwrap_or("Unknown channel")
}

/// Catalog entries for `/capabilities`: the console generates one form per
/// kind from this, including which fields are secret and which are required.
pub fn catalog() -> Value {
    Value::Array(KINDS.iter().map(|(id, name, fields)| json!({
        "id": id,
        "name": name,
        "fields": fields.iter().map(|f| json!({
            "key": f.key, "label": f.label, "hint": f.hint, "input": f.input,
            "required": f.required, "secret": f.input == "password",
            "options": if f.options.is_empty() { Value::Null } else { json!(f.options.split(',').collect::<Vec<_>>()) },
            "default": f.default,
        })).collect::<Vec<_>>()
    })).collect())
}

/// Reject a channel that could never send, at the moment it is saved.
pub fn validate(kind: &str, config: &Value) -> Result<()> {
    let Some(fields) = fields(kind) else {
        return Err(AppError::bad_request(format!(
            "unknown notification channel `{kind}`; expected one of {}",
            KINDS.iter().map(|(id, _, _)| *id).collect::<Vec<_>>().join(", "))));
    };
    for field in fields {
        let raw = config.get(field.key);
        let text = match raw {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Bool(b)) => if *b { "1".into() } else { "0".into() },
            Some(Value::Number(n)) => n.to_string(),
            None => String::new(),
            Some(other) => other.to_string(),
        };
        let hidden = text == "******";
        if field.required && text.is_empty() && !hidden {
            return Err(AppError::bad_request(format!("{kind} channel requires `{}` ({})", field.key, field.label)));
        }
        if field.input == "json" && !text.is_empty() && !hidden && serde_json::from_str::<Value>(&text).is_err() {
            return Err(AppError::bad_request(format!("{kind} channel `{}` must be valid JSON", field.key)));
        }
        if field.input == "select" && !text.is_empty() && !hidden && !field.options.split(',').any(|o| o == text) {
            return Err(AppError::bad_request(format!(
                "{kind} channel `{}` must be one of {}", field.key, field.options)));
        }
    }
    Ok(())
}

/// One line that identifies where a channel sends, without leaking secrets.
pub fn summary(kind: &str, config: &Value) -> String {
    let get = |k: &str| config.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    match kind {
        "mail" => {
            let host = get("smtpHost");
            if host.is_empty() { return kind_name(kind).into(); }
            let port = config.get("smtpPort").map(|v| v.to_string().trim_matches('"').to_string()).unwrap_or_default();
            let to = get("receiver");
            format!("{to} via {host}{}{}", if port.is_empty() { "" } else { ":" }, port)
        }
        // DingTalk and Feishu call it `webhook`, the rest call it `url`.
        "dingtalk" | "feishu" | "webhook" | "workwx" => {
            let raw = if kind == "dingtalk" || kind == "feishu" { get("webhook") } else { get("url") };
            match url::Url::parse(&raw) {
                Ok(u) => format!("{}{}", u.host_str().unwrap_or(""), u.path()),
                Err(_) => if raw.is_empty() { kind_name(kind).into() } else { raw },
            }
        }
        _ => kind_name(kind).into(),
    }
}

fn field(ch: &ReportChannel, key: &str, default: &str) -> String {
    ch.config.get(key).and_then(|v| v.as_str()).map(str::to_string)
        .unwrap_or_else(|| default.to_string())
}
fn enabled(ch: &ReportChannel) -> bool {
    match ch.config.get("enabled") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s != "0" && s != "false",
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        _ => true,
    }
}

fn render(template: &str, subject: &str, body: &str, extra: &Value) -> String {
    let mut out = template.replace("__subject__", subject).replace("__body__", body)
        .replace("__timestamp__", &chrono::Utc::now().timestamp().to_string());
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            let plain = match v { Value::String(s) => s.clone(), _ => v.to_string() };
            out = out.replace(&format!("__{k}__"), &plain);
        }
    }
    out
}

fn dingtalk_sign(secret: &str) -> (String, String) {
    let ts = chrono::Utc::now().timestamp_millis().to_string();
    let data = format!("{ts}\n{secret}");
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("hmac");
    m.update(data.as_bytes());
    let sign = base64::engine::general_purpose::STANDARD.encode(m.finalize().into_bytes());
    (ts, sign)
}

fn feishu_sign(secret: &str) -> (String, String) {
    let ts = chrono::Utc::now().timestamp().to_string();
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(format!("{ts}\n{secret}").as_bytes()).expect("hmac");
    m.update(b"");
    (ts, base64::engine::general_purpose::STANDARD.encode(m.finalize().into_bytes()))
}

pub async fn send(core: &Shared, ch: &ReportChannel, subject: &str, body: &str, extra: &Value) -> Result<Value> {
    if !enabled(ch) { return Ok(json!({ "skipped": "channel disabled" })); }
    match ch.kind.as_str() {
        "mail" => send_mail(ch, subject, body),
        "webhook" => {
            let url = field(ch, "url", "");
            if url.is_empty() { return Err(AppError::bad_request("webhook channel requires url")); }
            let method = field(ch, "method", "POST").to_uppercase();
            let template = field(ch, "data", "{\"subject\":\"__subject__\",\"body\":\"__body__\"}");
            let payload = render(&template, subject, body, extra);
            let mut req = core.http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::POST), &url)
                .header("Content-Type", "application/json").body(payload);
            if let Some(obj) = ch.config.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in obj { req = req.header(k, render(v.as_str().unwrap_or(""), subject, body, extra)); }
            }
            let r = req.send().await?;
            if !r.status().is_success() { return Err(AppError::bad_gateway(format!("notification webhook returned {}", r.status()))); }
            Ok(json!({ "status": r.status().as_u16(), "channel": ch.name }))
        }
        "dingtalk" => {
            let url = field(ch, "webhook", "");
            if url.is_empty() { return Err(AppError::bad_request("dingtalk channel requires webhook")); }
            let secret = field(ch, "secret", "");
            let target = if secret.is_empty() {
                url.clone()
            } else {
                let (ts, sign) = dingtalk_sign(&secret);
                // Build the query through `Url` rather than concatenating: a
                // webhook that already carries `?access_token=` needs `&`, and
                // the old string maths emitted `&timestamp` with no `?` at all.
                let mut u = url::Url::parse(&url)
                    .map_err(|e| AppError::bad_request(format!("dingtalk webhook: {e}")))?;
                u.query_pairs_mut().append_pair("timestamp", &ts).append_pair("sign", &sign);
                u.to_string()
            };
            let r = core.http.post(&target)
                .json(&json!({"msgtype":"text","text":{"content": format!("{subject}\n\n{body}")}}))
                .send().await?;
            let text = r.text().await?;
            let ok = serde_json::from_str::<Value>(&text).ok()
                .and_then(|v| v.get("errcode").and_then(|e| e.as_i64())).map(|c| c == 0)
                .unwrap_or_else(|| text.contains("\"errcode\":0"));
            if ok { Ok(json!({ "channel": ch.name, "response": text })) }
            else { Err(AppError::bad_gateway(format!("DingTalk: {text}"))) }
        }
        "feishu" => {
            let url = field(ch, "webhook", "");
            if url.is_empty() { return Err(AppError::bad_request("feishu channel requires webhook")); }
            let secret = field(ch, "secret", "");
            // Feishu accepts an unsigned card; signing with an empty secret is
            // rejected, so only stamp the fields when a secret is configured.
            let payload = if secret.is_empty() {
                json!({ "msg_type": "text", "content": { "text": format!("{subject}\n\n{body}") } })
            } else {
                let (ts, sign) = feishu_sign(&secret);
                json!({ "timestamp": ts, "sign": sign, "msg_type": "text",
                    "content": { "text": format!("{subject}\n\n{body}") } })
            };
            let r = core.http.post(&url).json(&payload).send().await?;
            let status = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            let code = serde_json::from_str::<Value>(&text).ok()
                .and_then(|v| v.get("code").or_else(|| v.get("StatusCode")).and_then(|c| c.as_i64()));
            if status < 300 && code.unwrap_or(0) == 0 {
                Ok(json!({ "status": status, "channel": ch.name, "response": text }))
            } else {
                Err(AppError::bad_gateway(format!("Feishu: {text}")))
            }
        }
        "workwx" => {
            let url = field(ch, "url", "");
            if url.is_empty() { return Err(AppError::bad_request("workwx channel requires url")); }
            let template = field(ch, "data", "{\"msgtype\":\"news\",\"news\":{\"articles\":[{\"title\":\"__subject__\",\"description\":\"__body__\"}]}}");
            let payload = render(&template, subject, body, extra);
            let r = core.http.post(&url).header("Content-Type", "application/json").body(payload).send().await?;
            let status = r.status().as_u16();
            let text = r.text().await.unwrap_or_default();
            let code = serde_json::from_str::<Value>(&text).ok()
                .and_then(|v| v.get("errcode").and_then(|e| e.as_i64()));
            if status < 300 && code.unwrap_or(0) == 0 {
                Ok(json!({ "status": status, "channel": ch.name, "response": text }))
            } else {
                Err(AppError::bad_gateway(format!("WeCom: {text}")))
            }
        }
        other => Err(AppError::bad_request(format!("unknown notification channel: {other}"))),
    }
}

fn send_mail(ch: &ReportChannel, subject: &str, body: &str) -> Result<Value> {
    use lettre::{Message, SmtpTransport, Transport};
    let host = field(ch, "smtpHost", "");
    if host.is_empty() { return Err(AppError::bad_request("mail channel requires smtpHost")); }
    let port: u16 = field(ch, "smtpPort", "465").parse().unwrap_or(465);
    let sender = field(ch, "sender", "");
    let receiver = field(ch, "receiver", "");
    let user = field(ch, "username", &sender);
    let password = field(ch, "password", "");
    let email = Message::builder()
        .from(sender.parse().map_err(|e| AppError::bad_request(format!("sender: {e}")))?)
        .to(receiver.parse().map_err(|e| AppError::bad_request(format!("receiver: {e}")))?)
        .subject(subject)
        .header(lettre::message::header::ContentType::TEXT_PLAIN)
        .body(body.to_string()).map_err(|e| AppError::bad_request(format!("mail body: {e}")))?;
    let creds = lettre::transport::smtp::authentication::Credentials::new(user, password);
    let tls = match ch.config.get("smtpTLS") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "1" || s == "true",
        _ => port == 465,
    };
    let mailer = if tls {
        SmtpTransport::relay(&host).map_err(|e| AppError::bad_gateway(format!("SMTP relay: {e}")))?
            .port(port).credentials(creds).build()
    } else {
        SmtpTransport::builder_dangerous(&host).port(port).credentials(creds).build()
    };
    let response = mailer.send(&email).map_err(|e| AppError::bad_gateway(format!("SMTP send: {e}")))?;
    Ok(json!({ "channel": ch.name, "smtp": host, "response": response.message().collect::<Vec<_>>().join("") }))
}

/// `report_types` accepts channel ids or channel kinds, supporting
/// multi-account alarm lists.
pub async fn notify_many(core: &Shared, report_types: &[String], subject: &str, body: &str, extra: &Value) -> Vec<Value> {
    let db = core.store.snapshot();
    let mut chosen: Vec<ReportChannel> = Vec::new();
    for item in report_types {
        for token in item.split(',') {
            let token = token.trim();
            if token.is_empty() { continue; }
            if let Ok(id) = token.parse::<i64>() {
                if let Some(ch) = db.channels.iter().find(|c| c.id == id) { if !chosen.iter().any(|c| c.id == ch.id) { chosen.push(ch.clone()); } }
            } else if let Some(ch) = db.channels.iter().find(|c| c.kind == token) {
                if !chosen.iter().any(|c| c.id == ch.id) { chosen.push(ch.clone()); }
            }
        }
    }
    let mut out = Vec::new();
    for ch in chosen {
        let result = match send(core, &ch, subject, body, extra).await {
            Ok(v) => json!({ "channel": ch.name, "ok": true, "result": v }),
            Err(e) => {
                let _ = core.emit("notify.failed", "notify", json!({"channel": ch.name, "error": e.to_string()})).await;
                json!({ "channel": ch.name, "ok": false, "error": e.to_string() })
            }
        };
        out.push(result);
    }
    out
}

pub async fn test(core: &Shared, id: i64) -> Result<Value> {
    let ch = core.store.snapshot().channels.into_iter().find(|c| c.id == id)
        .ok_or_else(|| AppError::not_found("notification channel not found"))?;
    if !enabled(&ch) {
        return Err(AppError::bad_request(format!("channel `{}` is disabled", ch.name)));
    }
    let result = send(core, &ch, "ssld notification test", "This is a test message from ssld.", &json!({})).await?;
    let _ = core.emit("channel.test", "notify", json!({"channel_id": id, "channel": ch.name})).await;
    Ok(result)
}

/// Test a channel that has not been saved yet, so the console can prove the
/// credentials work before the operator commits them.
pub async fn test_draft(core: &Shared, kind: &str, name: &str, config: &Value) -> Result<Value> {
    validate(kind, config)?;
    let ch = ReportChannel { id: 0, name: if name.trim().is_empty() { "unsaved channel".into() } else { name.trim().into() },
        kind: kind.into(), config: config.clone(), created_at: String::new(), updated_at: String::new() };
    if !enabled(&ch) { return Err(AppError::bad_request("the channel is disabled, enable it to send a test")); }
    send(core, &ch, "ssld notification test", "This is a test message from ssld.", &json!({})).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_channel_ships_a_form_the_console_can_render() {
        let catalog = catalog();
        let kinds = catalog.as_array().expect("catalog is a list");
        assert_eq!(kinds.len(), KINDS.len());
        for kind in kinds {
            let id = kind["id"].as_str().unwrap();
            let fields = kind["fields"].as_array().unwrap();
            assert!(!fields.is_empty(), "{id} has no fields");
            assert!(fields.iter().any(|f| f["required"] == true), "{id} has nothing required");
            assert!(fields.iter().any(|f| f["key"] == "enabled"), "{id} cannot be switched off");
            // The form the console builds and the fields validation demands
            // must come from the same table, or a channel can be saved in a
            // shape it will never be able to send with.
            assert_eq!(fields.len(), fields_kind_count(id), "{id} field drift");
        }
    }

    fn fields_kind_count(kind: &str) -> usize { fields(kind).unwrap().len() }

    #[test]
    fn a_channel_that_could_never_send_is_rejected_when_it_is_saved() {
        assert!(validate("mail", &json!({})).is_err());
        let err = validate("mail", &json!({"smtpHost": "smtp.example.com"})).unwrap_err().to_string();
        assert!(err.contains("smtpPort") || err.contains("sender"), "{err}");
        assert!(validate("webhook", &json!({"url": "https://example.com/hook", "method": "POST"})).is_ok());
        assert!(validate("webhook", &json!({"url": "https://example.com/hook", "method": "FETCH"})).is_err());
        assert!(validate("webhook", &json!({"url": "https://example.com/hook", "method": "POST", "headers": "{oops"})).is_err());
        assert!(validate("nonsense", &json!({})).is_err());
    }

    #[test]
    fn a_secret_that_comes_back_masked_is_not_treated_as_missing() {
        // The API returns `******`; saving the form unchanged must not wipe it.
        assert!(validate("dingtalk", &json!({"webhook": "https://oapi.dingtalk.com/robot/send?access_token=x",
            "secret": "******"})).is_ok());
        assert!(validate("mail", &json!({"smtpHost": "smtp.example.com", "smtpPort": 465,
            "sender": "a@example.com", "receiver": "b@example.com", "password": "******"})).is_ok());
    }

    #[test]
    fn the_summary_names_the_target_without_leaking_the_secret() {
        let url = json!({"url": "https://hooks.example.com/services/T00/B00?token=supersecret", "method": "POST"});
        let s = summary("webhook", &url);
        assert_eq!(s, "hooks.example.com/services/T00/B00");
        assert!(!s.contains("supersecret"));
        assert_eq!(summary("mail", &json!({"smtpHost": "smtp.example.com", "smtpPort": 465,
            "receiver": "ops@example.com"})), "ops@example.com via smtp.example.com:465");
    }
}
