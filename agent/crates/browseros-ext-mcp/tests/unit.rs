//! Unit and in-process integration tests for auth, redaction, paths, ZIP, CRX3 and startup refusals.

use std::{
    error::Error,
    io::Read as _,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::Arc,
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    middleware,
    routing::get,
};
use browseros_ext_mcp::{
    auth::{
        SecurityState, authenticate_request, constant_time_token_eq, host_is_allowed,
        security_guard,
    },
    config::Config,
    redact::Redactor,
    ziputil,
};
use serde_json::json;
use sha2::Digest as _;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn Error>>;

fn make_config(root: &Path) -> Config {
    Config {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 8788,
        mcp_path: "/mcp".to_string(),
        token_env: "BROWSEROS_EXT_MCP_TOKEN".to_string(),
        token: "test-secret-token-0123456789abcdef".to_string(),
        read_only: false,
        cdp_port: Some(9222),
        launch_browser: None,
        profile_dir: None,
        keep_profile: false,
        no_sandbox: false,
        allowed_dirs: vec![root.to_path_buf()],
        artifact_dir: root.join("artifacts"),
        allowed_origins: vec!["http://localhost:7777".to_string()],
        allow_non_loopback: false,
        max_body_bytes: 2 * 1024 * 1024,
        rate_limit_per_sec: 100_000.0,
        rate_limit_burst: 100_000.0,
        max_streams_global: 16,
        max_streams_per_target: 4,
        max_stream_fps: 30,
    }
}

fn test_uri(url: &str) -> axum::http::Uri {
    url.parse()
        .unwrap_or_else(|_| "/".parse().unwrap_or_default())
}

fn bearer_value(token: &str) -> Result<header::HeaderValue, Box<dyn Error>> {
    Ok(header::HeaderValue::from_str(&format!("Bearer {token}"))?)
}

#[test]
fn constant_time_compare_and_auth_modes() -> TestResult {
    let expected = "my-strong-token-1234567890";
    assert!(constant_time_token_eq(expected, expected));
    assert!(!constant_time_token_eq(
        expected,
        "my-strong-token-1234567890x"
    ));
    assert!(!constant_time_token_eq("", expected));

    let mut ok_headers = header::HeaderMap::new();
    ok_headers.insert(header::AUTHORIZATION, bearer_value(expected)?);
    let uri = test_uri("http://127.0.0.1:8788/mcp");
    assert!(authenticate_request(&ok_headers, &uri, expected).is_ok());

    let q_headers = header::HeaderMap::new();
    let quri = test_uri(&format!("http://127.0.0.1:8788/mcp?token={expected}"));
    assert!(authenticate_request(&q_headers, &quri, expected).is_ok());
    assert!(authenticate_request(&q_headers, &uri, expected).is_err());

    let mismatch_uri = test_uri("http://127.0.0.1:8788/mcp?token=other-token");
    assert!(authenticate_request(&ok_headers, &mismatch_uri, expected).is_err());
    assert!(authenticate_request(&ok_headers, &quri, expected).is_ok());

    let mut basic_headers = header::HeaderMap::new();
    basic_headers.insert(
        header::AUTHORIZATION,
        header::HeaderValue::from_static("Basic abc"),
    );
    assert!(authenticate_request(&basic_headers, &uri, expected).is_err());

    let mut mixed_headers = header::HeaderMap::new();
    mixed_headers.insert(header::AUTHORIZATION, bearer_value(expected)?);
    let dup_query = test_uri("http://127.0.0.1:8788/mcp?token=a&token=b");
    assert!(authenticate_request(&mixed_headers, &dup_query, expected).is_err());
    Ok(())
}

#[test]
fn host_rules() {
    let loopback: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut h = header::HeaderMap::new();
    h.insert(
        header::HOST,
        header::HeaderValue::from_static("127.0.0.1:8788"),
    );
    assert!(host_is_allowed(&h, loopback));
    h.insert(
        header::HOST,
        header::HeaderValue::from_static("localhost:8788"),
    );
    assert!(host_is_allowed(&h, loopback));
    h.insert(
        header::HOST,
        header::HeaderValue::from_static("evil.example.com"),
    );
    assert!(!host_is_allowed(&h, loopback));
    h.insert(
        header::HOST,
        header::HeaderValue::from_static("127.0.0.1.evil.com"),
    );
    assert!(!host_is_allowed(&h, loopback));
}

fn mk_req(method: &str, extra: &[(&str, &str)]) -> Result<Request<Body>, Box<dyn Error>> {
    let mut req = Request::new(Body::empty());
    *req.method_mut() = axum::http::Method::from_bytes(method.as_bytes())?;
    *req.uri_mut() = test_uri("http://127.0.0.1:8788/mcp");
    req.headers_mut().insert(
        header::HOST,
        header::HeaderValue::from_static("127.0.0.1:8788"),
    );
    for (k, v) in extra {
        let name = header::HeaderName::from_bytes(k.as_bytes())?;
        req.headers_mut()
            .insert(name, header::HeaderValue::from_str(v)?);
    }
    Ok(req)
}

#[tokio::test]
async fn middleware_enforces_auth_origin_cors_and_rate_limit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut cfg = make_config(tmp.path());
    cfg.rate_limit_per_sec = 2.0;
    cfg.rate_limit_burst = 20.0;
    let sec = Arc::new(SecurityState::new(&cfg));
    let app = Router::new()
        .route("/mcp", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(sec, security_guard));

    let good = app
        .clone()
        .oneshot(mk_req(
            "GET",
            &[("authorization", "Bearer test-secret-token-0123456789abcdef")],
        )?)
        .await?;
    assert_eq!(good.status(), StatusCode::OK);

    let no_token = app.clone().oneshot(mk_req("GET", &[])?).await?;
    assert_eq!(no_token.status(), StatusCode::UNAUTHORIZED);

    let bad_origin = app
        .clone()
        .oneshot(mk_req(
            "GET",
            &[
                ("authorization", "Bearer test-secret-token-0123456789abcdef"),
                ("origin", "https://evil.example"),
            ],
        )?)
        .await?;
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    let bad_host_req = {
        let mut r = mk_req(
            "GET",
            &[("authorization", "Bearer test-secret-token-0123456789abcdef")],
        )?;
        r.headers_mut().insert(
            header::HOST,
            header::HeaderValue::from_static("evil.example.com"),
        );
        r
    };
    let bad_host = app.clone().oneshot(bad_host_req).await?;
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    let good_origin = app
        .clone()
        .oneshot(mk_req(
            "GET",
            &[
                ("authorization", "Bearer test-secret-token-0123456789abcdef"),
                ("origin", "http://localhost:7777"),
            ],
        )?)
        .await?;
    assert_eq!(good_origin.status(), StatusCode::OK);
    assert_eq!(
        good_origin
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:7777")
    );

    let preflight = app
        .clone()
        .oneshot(mk_req("OPTIONS", &[("origin", "http://localhost:7777")])?)
        .await?;
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    let acao = preflight
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(acao, "http://localhost:7777");
    assert_ne!(acao, "*");

    let mut last_status = StatusCode::OK;
    for _ in 0..30 {
        let r = app
            .clone()
            .oneshot(mk_req(
                "GET",
                &[("authorization", "Bearer test-secret-token-0123456789abcdef")],
            )?)
            .await?;
        last_status = r.status();
    }
    assert_eq!(last_status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[test]
fn redaction_removes_token_headers_and_urls() {
    let secret = "tok-secret-abcdef123456";
    let redactor = Redactor::new(secret);
    let dirty = format!(
        "url http://127.0.0.1/api?token={secret}&x=1 Authorization: Bearer {secret} {{\"cookie\": \"abc\"}} secret={secret}"
    );
    let clean = redactor.clean_text(&dirty);
    assert!(!clean.contains(secret));
    assert!(clean.contains("[REDACTED]"));

    let headers = redactor.redact_headers(&json!({
        "Authorization": "Bearer xyz",
        "Cookie": "a=b",
        "Set-Cookie": "session=1",
        "Content-Type": "application/json",
        "X-Custom": "ok"
    }));
    assert_eq!(headers["Authorization"], "[REDACTED]");
    assert_eq!(headers["Cookie"], "[REDACTED]");
    assert_eq!(headers["Set-Cookie"], "[REDACTED]");
    assert_eq!(headers["Content-Type"], "application/json");
    assert_eq!(headers["X-Custom"], "ok");

    let u =
        redactor.redact_url("http://127.0.0.1:8080/api?token=supersecret&access_token=abc&id=42");
    assert!(!u.contains("supersecret"));
    assert!(!u.contains("access_token=abc"));
    assert!(u.contains("id=42"));
}

#[test]
fn project_and_artifact_path_boundaries() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let allowed = tmp.path().join("allowed");
    std::fs::create_dir_all(&allowed)?;
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside)?;
    std::fs::create_dir_all(tmp.path().join("artifacts"))?;
    let mut cfg = make_config(&allowed);
    cfg.allowed_dirs = vec![browseros_ext_mcp::config::canonical_clean(&allowed)?];
    cfg.artifact_dir = browseros_ext_mcp::config::canonical_clean(&tmp.path().join("artifacts"))?;

    assert!(
        cfg.authorize_project_path(&allowed.join("new-sub"), false)
            .is_ok()
    );
    assert!(
        cfg.authorize_project_path(&outside.join("evil"), false)
            .is_err()
    );
    let traversal = allowed.join("sub/../../outside/x");
    assert!(cfg.authorize_project_path(&traversal, false).is_err());
    assert!(
        cfg.authorize_artifact_path(&cfg.artifact_dir.join("t.json"), false)
            .is_ok()
    );
    assert!(
        cfg.authorize_artifact_path(&outside.join("t.json"), false)
            .is_err()
    );
    Ok(())
}

#[test]
fn zip_archive_crc_and_deflate_are_valid() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("sub"))?;
    std::fs::write(
        src.join("manifest.json"),
        b"{\"manifest_version\":3,\"name\":\"T\"}",
    )?;
    std::fs::write(src.join("sub/a.txt"), vec![b'a'; 50_000])?;
    std::fs::write(src.join("sub/b.bin"), (0u8..=255u8).collect::<Vec<u8>>())?;
    std::fs::write(src.join("skip.crx"), b"crx-should-not-be-zipped")?;

    let zip_path = tmp.path().join("out.zip");
    let (count, size, sha) = ziputil::write_zip_dir(&src, &zip_path, &[])?;
    assert_eq!(count, 3);
    assert_eq!(size, std::fs::metadata(&zip_path)?.len());
    assert_eq!(sha, ziputil::sha256_file(&zip_path)?);

    let bytes = std::fs::read(&zip_path)?;
    assert!(bytes.len() > 22);
    let eocd_pos = bytes.len() - 22;
    assert_eq!(&bytes[eocd_pos..eocd_pos + 4], &[0x50, 0x4b, 0x05, 0x06]);
    let entries = usize::from(u16::from_le_bytes([
        bytes[eocd_pos + 10],
        bytes[eocd_pos + 11],
    ]));
    assert_eq!(entries, 3);
    let mut cd = u32::from_le_bytes([
        bytes[eocd_pos + 16],
        bytes[eocd_pos + 17],
        bytes[eocd_pos + 18],
        bytes[eocd_pos + 19],
    ]) as usize;
    for _ in 0..entries {
        assert_eq!(&bytes[cd..cd + 4], &[0x50, 0x4b, 0x01, 0x02]);
        let method = u16::from_le_bytes([bytes[cd + 10], bytes[cd + 11]]);
        assert_eq!(method, 8);
        let crc = u32::from_le_bytes([
            bytes[cd + 16],
            bytes[cd + 17],
            bytes[cd + 18],
            bytes[cd + 19],
        ]);
        let comp_size = u32::from_le_bytes([
            bytes[cd + 20],
            bytes[cd + 21],
            bytes[cd + 22],
            bytes[cd + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[cd + 28], bytes[cd + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cd + 30], bytes[cd + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cd + 32], bytes[cd + 33]]) as usize;
        let local_off = u32::from_le_bytes([
            bytes[cd + 42],
            bytes[cd + 43],
            bytes[cd + 44],
            bytes[cd + 45],
        ]) as usize;
        let name = String::from_utf8_lossy(&bytes[cd + 46..cd + 46 + name_len]).to_string();
        assert_eq!(&bytes[local_off..local_off + 4], &[0x50, 0x4b, 0x03, 0x04]);
        let l_name_len =
            u16::from_le_bytes([bytes[local_off + 26], bytes[local_off + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([bytes[local_off + 28], bytes[local_off + 29]]) as usize;
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let comp = &bytes[data_start..data_start + comp_size];
        let mut dec = flate2::read::DeflateDecoder::new(comp);
        let mut plain = Vec::new();
        dec.read_to_end(&mut plain)?;
        assert_eq!(ziputil::crc32(&plain), crc, "CRC mismatch for {name}");
        assert_eq!(plain, std::fs::read(src.join(&name))?);
        cd += 46 + name_len + extra_len + comment_len;
    }
    Ok(())
}

#[tokio::test]
async fn crx3_signature_verifies_with_openssl_when_key_explicit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = browseros_ext_mcp::config::canonical_clean(tmp.path())?;
    let key_path = root.join("key.pem");
    let pub_pem = root.join("pub.pem");
    let gen_out = tokio::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .arg("-out")
        .arg(&key_path)
        .output()
        .await?;
    assert!(
        gen_out.status.success(),
        "openssl genpkey failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let pkey = tokio::process::Command::new("openssl")
        .args(["pkey", "-pubout"])
        .arg("-in")
        .arg(&key_path)
        .arg("-out")
        .arg(&pub_pem)
        .output()
        .await?;
    assert!(pkey.status.success());

    let src = root.join("ext");
    std::fs::create_dir_all(&src)?;
    std::fs::write(
        src.join("manifest.json"),
        b"{\"manifest_version\":3,\"name\":\"SignedExt\",\"version\":\"1.0.0\"}",
    )?;
    let mut cfg = make_config(&root);
    cfg.artifact_dir = root.join("artifacts");
    std::fs::create_dir_all(&cfg.artifact_dir)?;

    let zip_path = root.join("pkg.zip");
    let (count, zip_size, zip_sha) = ziputil::write_zip_dir(&src, &zip_path, &[])?;
    assert_eq!(count, 1);
    let zip_bytes = std::fs::read(&zip_path)?;
    assert_eq!(zip_size, zip_bytes.len() as u64);
    assert_eq!(zip_sha, ziputil::sha256_hex(&zip_bytes));

    let res =
        browseros_ext_mcp::crx::sign_crx3(&cfg, &zip_path, &zip_bytes, &key_path, None).await?;
    let crx = std::fs::read(&res.crx_path)?;
    assert_eq!(&crx[..4], b"Cr24");
    assert_eq!(u32::from_le_bytes([crx[4], crx[5], crx[6], crx[7]]), 3);
    let header_len = u32::from_le_bytes([crx[8], crx[9], crx[10], crx[11]]) as usize;
    assert_eq!(&crx[12 + header_len..], &zip_bytes[..]);

    let outside_dir = tempfile::tempdir()?;
    let outside_key = outside_dir.path().join("k.pem");
    std::fs::copy(&key_path, &outside_key)?;
    assert!(
        browseros_ext_mcp::crx::sign_crx3(&cfg, &zip_path, &zip_bytes, &outside_key, None)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn startup_refuses_missing_token_non_loopback_and_wildcard_origin() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_browseros-ext-mcp");
    let tmp = tempfile::tempdir()?;

    let out1 = tokio::process::Command::new(bin)
        .args(["--cdp-port", "1"])
        .env_remove("BROWSEROS_EXT_MCP_TOKEN")
        .current_dir(tmp.path())
        .output()
        .await?;
    assert!(!out1.status.success());
    assert!(String::from_utf8_lossy(&out1.stderr).contains("BROWSEROS_EXT_MCP_TOKEN"));

    let out2 = tokio::process::Command::new(bin)
        .args(["--bind", "0.0.0.0", "--cdp-port", "1"])
        .env("BROWSEROS_EXT_MCP_TOKEN", "valid-test-token-123456")
        .current_dir(tmp.path())
        .output()
        .await?;
    assert!(!out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stderr).contains("non-loopback"));

    let out3 = tokio::process::Command::new(bin)
        .args(["--cdp-port", "1", "--allowed-origin", "*"])
        .env("BROWSEROS_EXT_MCP_TOKEN", "valid-test-token-123456")
        .current_dir(tmp.path())
        .output()
        .await?;
    assert!(!out3.status.success());
    Ok(())
}

fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
    let mut shift = 0u32;
    let mut out = 0u64;
    while let Some(b) = buf.get(*pos) {
        *pos += 1;
        out |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    out
}

fn pb_fields(buf: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos);
        let wire = tag & 7;
        if wire == 2 {
            let len = read_varint(buf, &mut pos) as usize;
            if let Some(slice) = buf.get(pos..pos + len) {
                out.push((tag >> 3, slice.to_vec()));
            }
            pos += len;
        } else {
            break;
        }
    }
    out
}

#[tokio::test]
async fn crx3_signature_payload_verifies_cryptographically() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = browseros_ext_mcp::config::canonical_clean(tmp.path())?;
    let key_path = root.join("key.pem");
    let pub_pem = root.join("pub.pem");
    let gen_out = tokio::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .arg("-out")
        .arg(&key_path)
        .output()
        .await?;
    assert!(gen_out.status.success());
    let pub_out = tokio::process::Command::new("openssl")
        .args(["pkey", "-pubout"])
        .arg("-in")
        .arg(&key_path)
        .arg("-out")
        .arg(&pub_pem)
        .output()
        .await?;
    assert!(pub_out.status.success());

    let src = root.join("ext");
    std::fs::create_dir_all(&src)?;
    std::fs::write(
        src.join("manifest.json"),
        b"{\"manifest_version\":3,\"name\":\"C\",\"version\":\"1.0.0\"}",
    )?;
    let mut cfg = make_config(&root);
    cfg.artifact_dir = root.join("artifacts");
    std::fs::create_dir_all(&cfg.artifact_dir)?;
    let zip_path = root.join("pkg.zip");
    let _ = ziputil::write_zip_dir(&src, &zip_path, &[])?;
    let zip_bytes = std::fs::read(&zip_path)?;
    let res =
        browseros_ext_mcp::crx::sign_crx3(&cfg, &zip_path, &zip_bytes, &key_path, None).await?;
    let crx = std::fs::read(&res.crx_path)?;
    let header_len = u32::from_le_bytes([crx[8], crx[9], crx[10], crx[11]]) as usize;
    let fields = pb_fields(&crx[12..12 + header_len]);
    let proof = fields
        .iter()
        .find(|(n, _)| *n == 2)
        .map(|(_, v)| v.clone())
        .ok_or("missing proof field")?;
    let signed_header_data = fields
        .iter()
        .find(|(n, _)| *n == 10000)
        .map(|(_, v)| v.clone())
        .ok_or("missing signed_header_data")?;
    let proof_fields = pb_fields(&proof);
    let public_key_der = proof_fields
        .iter()
        .find(|(n, _)| *n == 1)
        .map(|(_, v)| v.clone())
        .ok_or("missing public_key")?;
    let signature = proof_fields
        .iter()
        .find(|(n, _)| *n == 2)
        .map(|(_, v)| v.clone())
        .ok_or("missing signature")?;

    // crx_id check: first 16 bytes of SHA-256 of DER public key.
    let key_digest = sha2::Sha256::digest(&public_key_der);
    let derived_id_hex = ziputil::hex_encode(&key_digest[..16]);
    assert_eq!(derived_id_hex, res.crx_id_hex);

    let mut verify_payload = Vec::new();
    verify_payload.extend_from_slice(b"CRX3 SignedData\0");
    verify_payload.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
    verify_payload.extend_from_slice(&signed_header_data);
    verify_payload.extend_from_slice(&zip_bytes);
    let payload_file = root.join("verify-payload.bin");
    let sig_file = root.join("verify-sig.bin");
    std::fs::write(&payload_file, &verify_payload)?;
    std::fs::write(&sig_file, &signature)?;

    let verify = tokio::process::Command::new("openssl")
        .args(["dgst", "-sha256", "-verify"])
        .arg(&pub_pem)
        .arg("-signature")
        .arg(&sig_file)
        .args([
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
        ])
        .arg(&payload_file)
        .output()
        .await?;
    assert!(
        verify.status.success(),
        "CRX3 signature verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    Ok(())
}
