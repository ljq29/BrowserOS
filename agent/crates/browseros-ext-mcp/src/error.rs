//! Uniform error shape for tool handlers.
//!
//! Errors become MCP tool-level failures (`isError: true`) carrying `structuredContent` with a
//! stable machine-readable `code`, a redacted human `message`, and an `httpStatus` hint so
//! permission and not-found failures are unambiguous without breaking JSON-RPC framing.

use serde_json::{Value, json};

use crate::redact::Redactor;

#[derive(Debug, Clone)]
pub struct ToolError {
    pub code: String,
    pub message: String,
    pub http_status: u16,
    pub details: Option<Value>,
}

impl ToolError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, http_status: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            http_status,
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("INVALID_ARGUMENT", message, 400)
    }

    pub fn not_found(resource: &str) -> Self {
        Self::new("NOT_FOUND", format!("{resource} not found"), 404)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new("FORBIDDEN", message, 403)
    }

    pub fn timeout(tool: &str, timeout_ms: u64) -> Self {
        Self::new(
            "TIMEOUT",
            format!("tool {tool} exceeded its {timeout_ms} ms timeout"),
            504,
        )
    }

    pub fn from_anyhow(context: &str, err: &anyhow::Error, redactor: &Redactor) -> Self {
        let raw = format!("{err:#}");
        let cleaned = redactor.clean_text(&raw);
        let lower = raw.to_ascii_lowercase();
        let (code, status) = if lower.contains("outside authorized") {
            ("PATH_FORBIDDEN", 403)
        } else if lower.contains("detached")
            || lower.contains("session closed")
            || lower.contains("target closed")
            || lower.contains("worker restarted")
            || lower.contains("targetclosed")
            || lower.contains("not attached")
            || lower.contains("no target")
        {
            ("TARGET_OR_WORKER_GONE", 409)
        } else if lower.contains("connection") || lower.contains("browser unavailable") {
            ("CDP_CONNECTION_ERROR", 503)
        } else {
            ("CDP_ERROR", 502)
        };
        Self::new(code, format!("{context}: {cleaned}"), status)
    }

    pub fn to_value(&self, redactor: &Redactor) -> Value {
        let mut obj = json!({
            "ok": false,
            "code": self.code,
            "message": redactor.clean_text(&self.message),
            "httpStatus": self.http_status,
        });
        if let (Some(map), Some(details)) = (obj.as_object_mut(), &self.details) {
            map.insert("details".to_string(), redactor.clean_value(details));
        }
        obj
    }
}

pub fn extension_id_from_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix("chrome-extension://")?;
    let host: String = rest
        .chars()
        .take_while(|c| *c != '/' && *c != ':' && *c != '?')
        .collect();
    if host.len() == 32 && host.chars().all(|c| ('a'..='p').contains(&c)) {
        Some(host)
    } else {
        None
    }
}
