//! Redaction helpers for logs, network captures, errors and tool outputs.
//!
//! Besides pattern-based redaction of `token=` query parameters, `Authorization: Bearer`
//! strings and sensitive HTTP headers, every outgoing string has the literal configured MCP
//! token removed so an echoed error message can never leak credentials.

use std::sync::OnceLock;

use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use serde_json::{Map, Value};

#[derive(Clone)]
pub struct Redactor {
    secret: String,
}

fn query_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([?&](?:token|access_token|id_token|refresh_token|api_key|apikey|auth|password|secret)=)[^&\s"'#\\]*"#,
        )
        .ok()
    })
    .as_ref()
}

fn bearer_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+").ok())
        .as_ref()
}

fn header_assignment_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)("(?:authorization|proxy-authorization|cookie|set-cookie)"\s*:\s*")[^"]*(")"#,
        )
        .ok()
    })
    .as_ref()
}

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "x-auth-token"
                | "x-access-token"
                | "x-csrf-token"
        )
}

pub fn is_sensitive_query_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || matches!(
            lower.as_str(),
            "api_key"
                | "apikey"
                | "key"
                | "auth"
                | "password"
                | "passwd"
                | "session"
                | "sessionid"
                | "code"
        )
}

impl Redactor {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    pub fn clean_text(&self, input: &str) -> String {
        let mut out = input.to_string();
        if let Some(re) = query_re() {
            out = re.replace_all(&out, "${1}[REDACTED]").into_owned();
        }
        if let Some(re) = bearer_re() {
            out = re.replace_all(&out, "${1}[REDACTED]").into_owned();
        }
        if let Some(re) = header_assignment_re() {
            out = re.replace_all(&out, "${1}[REDACTED]${2}").into_owned();
        }
        if self.secret.len() >= 8 {
            out = out.replace(&self.secret, "[REDACTED]");
        }
        out
    }

    pub fn clean_value(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.clean_text(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.clean_value(v)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), self.clean_value(v));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }

    pub fn redact_url(&self, raw: &str) -> String {
        if let Ok(mut url) = url::Url::parse(raw) {
            if url.password().is_some() {
                let _ = url.set_password(Some("REDACTED"));
            }
            if !url.username().is_empty() && url.password().is_some() {
                let _ = url.set_username("REDACTED");
            }
            let pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| {
                    if is_sensitive_query_key(&k) {
                        (k.to_string(), "[REDACTED]".to_string())
                    } else {
                        (k.to_string(), self.clean_text(&v))
                    }
                })
                .collect();
            if url.query().is_some() {
                url.set_query(None);
                if !pairs.is_empty() {
                    let mut qp = url.query_pairs_mut();
                    for (k, v) in pairs {
                        qp.append_pair(&k, &v);
                    }
                }
            }
            self.clean_text(url.as_str())
        } else {
            self.clean_text(raw)
        }
    }

    pub fn redact_headers(&self, headers: &Value) -> Value {
        match headers {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    if is_sensitive_header(k) {
                        out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                    } else {
                        out.insert(k.clone(), self.clean_value(v));
                    }
                }
                Value::Object(out)
            }
            other => self.clean_value(other),
        }
    }

    /// Decodes base64 strings only to inspect length limits; never returns raw decoded text.
    pub fn check_base64_size(encoded: &str) -> Option<usize> {
        STANDARD.decode(encoded).ok().map(|v| v.len())
    }
}
