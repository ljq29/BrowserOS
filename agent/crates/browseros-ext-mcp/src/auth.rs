//! Authentication, Host/Origin validation, CORS policy and token-bucket rate limiting.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode, Uri,
        header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
            AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, VARY, WWW_AUTHENTICATE,
        },
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use tokio_util::sync::CancellationToken;

use crate::config::Config;

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

pub struct SecurityState {
    pub token: String,
    pub allowed_origins: Vec<String>,
    pub bind_ip: IpAddr,
    pub rate_per_sec: f64,
    pub burst: f64,
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
    pub cancel: CancellationToken,
    pub started_at: Instant,
}

impl SecurityState {
    pub fn new(config: &Config) -> Self {
        Self {
            token: config.token.clone(),
            allowed_origins: config.allowed_origins.clone(),
            bind_ip: config.bind,
            rate_per_sec: config.rate_limit_per_sec,
            burst: config.rate_limit_burst,
            buckets: Mutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
            started_at: Instant::now(),
        }
    }

    fn allow_rate(&self, ip: IpAddr) -> bool {
        let mut buckets = lock_recover(&self.buckets);
        if buckets.len() > 4096 {
            let cutoff = Duration::from_secs(60);
            buckets.retain(|_, b| b.last_refill.elapsed() < cutoff);
        }
        let now = Instant::now();
        let bucket = buckets.entry(ip).or_insert(TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn lock_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Constant-time comparison over fixed-size SHA-256 digests so token length and prefix do
/// not influence comparison time.
pub fn constant_time_token_eq(candidate: &str, expected: &str) -> bool {
    let a = Sha256::digest(candidate.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenRejection {
    Missing,
    Malformed,
    Mismatch,
    Invalid,
}

fn header_bearer(headers: &HeaderMap) -> Result<Option<String>, TokenRejection> {
    let Some(raw) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| TokenRejection::Malformed)?;
    let (scheme, rest) = text.split_once(' ').ok_or(TokenRejection::Malformed)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(TokenRejection::Malformed);
    }
    let value = rest.trim();
    if value.is_empty() || value.contains(char::is_whitespace) {
        return Err(TokenRejection::Malformed);
    }
    Ok(Some(value.to_string()))
}

fn query_tokens(uri: &Uri) -> Vec<String> {
    let mut values = Vec::new();
    if let Some(q) = uri.query() {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k == "token" {
                values.push(v.to_string());
            }
        }
    }
    values
}

pub fn authenticate_request(
    headers: &HeaderMap,
    uri: &Uri,
    expected: &str,
) -> Result<(), TokenRejection> {
    let header_token = header_bearer(headers)?;
    let q_values = query_tokens(uri);
    let query_token = match q_values.len() {
        0 => None,
        1 => Some(q_values[0].clone()),
        _ => {
            if q_values.iter().all(|v| *v == q_values[0]) {
                Some(q_values[0].clone())
            } else {
                return Err(TokenRejection::Mismatch);
            }
        }
    };
    let token = match (header_token, query_token) {
        (Some(h), Some(q)) => {
            if !constant_time_token_eq(&h, &q) {
                return Err(TokenRejection::Mismatch);
            }
            h
        }
        (Some(h), None) => h,
        (None, Some(q)) => q,
        (None, None) => return Err(TokenRejection::Missing),
    };
    if constant_time_token_eq(&token, expected) {
        Ok(())
    } else {
        Err(TokenRejection::Invalid)
    }
}

pub fn host_is_allowed(headers: &HeaderMap, bind_ip: IpAddr) -> bool {
    let Some(raw) = headers.get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let authority = raw.trim().to_ascii_lowercase();
    let host_part = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            h.to_string()
        } else {
            authority.clone()
        }
    } else {
        authority.clone()
    };
    matches!(host_part.as_str(), "127.0.0.1" | "localhost" | "::1")
        || host_part == bind_ip.to_string()
}

fn normalized_origin(headers: &HeaderMap) -> Option<String> {
    headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_end_matches('/').to_ascii_lowercase())
}

fn attach_cors(response: &mut Response, origin: Option<&str>) {
    let Some(origin) = origin else {
        return;
    };
    let headers = response.headers_mut();
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("MCP-Session-Id, MCP-Protocol-Version, X-Frame-Seq"),
    );
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({"error": code, "message": message}))
        .unwrap_or_else(|_| b"{\"error\":\"request failed\"}".to_vec());
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// Protects every non-`/healthz` route: Host allowlist, Origin/CORS allowlist, per-IP token
/// bucket rate limit, Bearer/query token authentication, and redacted request logging.
pub async fn security_guard(
    State(sec): State<std::sync::Arc<SecurityState>>,
    req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let origin = normalized_origin(req.headers());

    if !host_is_allowed(req.headers(), sec.bind_ip) {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden_host",
            "Host header is not allowed",
        );
    }
    if let Some(origin_val) = &origin
        && !sec
            .allowed_origins
            .iter()
            .any(|allowed| allowed == origin_val)
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden_origin",
            "Origin is not in the allowlist",
        );
    }

    if method == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        attach_cors(&mut resp, origin.as_deref());
        let h = resp.headers_mut();
        h.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
        );
        h.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "Authorization, Content-Type, MCP-Protocol-Version, MCP-Session-Id, Last-Event-ID",
            ),
        );
        h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        return resp;
    }

    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !sec.allow_rate(client_ip) {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "request rate limit exceeded",
        );
    }

    if let Err(reason) = authenticate_request(req.headers(), req.uri(), &sec.token) {
        let code_str = match reason {
            TokenRejection::Missing => "missing token",
            TokenRejection::Malformed => "malformed authorization header",
            TokenRejection::Mismatch => "conflicting or multiple token values",
            TokenRejection::Invalid => "invalid token",
        };
        // Never log header values, query strings, or the candidate token itself.
        tracing::debug!(%code_str, path = %path, "request authentication rejected");
        let mut resp = json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "valid bearer token required (Authorization: Bearer <token> or ?token=<token>)",
        );
        resp.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"browseros-ext-mcp\""),
        );
        attach_cors(&mut resp, origin.as_deref());
        return resp;
    }

    let mut response = next.run(req).await;
    attach_cors(&mut response, origin.as_deref());
    tracing::info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        latency_ms = start.elapsed().as_millis() as u64,
        "http request completed"
    );
    response
}

/// Infallible helper used by the stream body unfold state machine.
pub type StreamChunkResult = Result<axum::body::Bytes, Infallible>;
