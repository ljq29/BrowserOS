//! Optional CRX3 packaging using a user-supplied private key via the `openssl` CLI.
//!
//! No private key is bundled or generated implicitly. The key file must already live inside
//! an explicitly authorized project directory, and signing spawns `openssl` with argv arrays
//! (never a shell). Protobuf encoding follows Chromium's `components/crx_file/crx3.proto`.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::{config::Config, ziputil};

pub struct CrxResult {
    pub crx_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub crx_id_hex: String,
}

pub async fn sign_crx3(
    config: &Config,
    zip_path: &Path,
    zip_bytes: &[u8],
    private_key_path: &Path,
    openssl_path: Option<&Path>,
) -> anyhow::Result<CrxResult> {
    // Restrict key material to explicitly authorized project roots so the tool cannot sign
    // with arbitrary keys from the user's home directory.
    let key_path = config
        .authorize_project_path(private_key_path, true)
        .context("CRX signing private key must be inside an authorized project directory")?;
    let pem = std::fs::read(&key_path)?;
    if !pem.windows(11).any(|w| w == b"PRIVATE KEY") {
        bail!("CRX signing key file does not look like a PEM private key");
    }

    let openssl = openssl_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("openssl"));

    let pub_out = Command::new(&openssl)
        .arg("pkey")
        .arg("-in")
        .arg(&key_path)
        .arg("-pubout")
        .arg("-outform")
        .arg("DER")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("failed to run openssl pkey (is openssl on PATH?)")?;
    if !pub_out.status.success() || pub_out.stdout.is_empty() {
        bail!(
            "openssl pkey failed: {}",
            String::from_utf8_lossy(&pub_out.stderr)
        );
    }
    let public_key_der = pub_out.stdout;
    let key_hash = Sha256::digest(&public_key_der);
    let mut crx_id = [0u8; 16];
    crx_id.copy_from_slice(&key_hash[..16]);

    // SignedData { optional bytes crx_id = 1; }
    let mut signed_header_data = Vec::with_capacity(18);
    signed_header_data.push(0x0a);
    signed_header_data.push(16);
    signed_header_data.extend_from_slice(&crx_id);

    let mut payload = Vec::with_capacity(zip_bytes.len() + 64);
    payload.extend_from_slice(b"CRX3 SignedData\0");
    payload.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
    payload.extend_from_slice(&signed_header_data);
    payload.extend_from_slice(zip_bytes);

    let work_dir = config
        .artifact_dir
        .join(".signing")
        .join(uuid::Uuid::new_v4().simple().to_string());
    std::fs::create_dir_all(&work_dir)?;
    let payload_file = work_dir.join("payload.bin");
    let sig_file = work_dir.join("signature.bin");
    std::fs::write(&payload_file, &payload)?;

    let sign_res = Command::new(&openssl)
        .arg("dgst")
        .arg("-sha256")
        .arg("-sign")
        .arg(&key_path)
        .arg("-sigopt")
        .arg("rsa_padding_mode:pss")
        .arg("-sigopt")
        .arg("rsa_pss_saltlen:digest")
        .arg("-out")
        .arg(&sig_file)
        .arg(&payload_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("failed to run openssl dgst for CRX3 signing")?;

    let signing_result = async {
        if !sign_res.status.success() {
            bail!(
                "openssl dgst signing failed (CRX3 RSA keys require PKCS#1 or RSA-PSS capable RSA key): {}",
                String::from_utf8_lossy(&sign_res.stderr)
            );
        }
        let signature = std::fs::read(&sig_file)?;

        let mut proof = Vec::new();
        put_tag(&mut proof, 1, 2);
        put_varint(&mut proof, public_key_der.len() as u64);
        proof.extend_from_slice(&public_key_der);
        put_tag(&mut proof, 2, 2);
        put_varint(&mut proof, signature.len() as u64);
        proof.extend_from_slice(&signature);

        let mut header = Vec::new();
        put_tag(&mut header, 2, 2);
        put_varint(&mut header, proof.len() as u64);
        header.extend_from_slice(&proof);
        put_tag(&mut header, 10000, 2);
        put_varint(&mut header, signed_header_data.len() as u64);
        header.extend_from_slice(&signed_header_data);

        let mut crx = Vec::with_capacity(header.len() + zip_bytes.len() + 12);
        crx.extend_from_slice(b"Cr24");
        crx.extend_from_slice(&3u32.to_le_bytes());
        crx.extend_from_slice(&(header.len() as u32).to_le_bytes());
        crx.extend_from_slice(&header);
        crx.extend_from_slice(zip_bytes);

        let crx_path = {
            let mut p = zip_path.to_path_buf();
            p.set_extension("crx");
            p
        };
        std::fs::write(&crx_path, &crx)?;
        Ok::<CrxResult, anyhow::Error>(CrxResult {
            size_bytes: crx.len() as u64,
            sha256: ziputil::sha256_hex(&crx),
            crx_id_hex: ziputil::hex_encode(&crx_id),
            crx_path,
        })
    }
    .await;

    let _ = std::fs::remove_dir_all(&work_dir);
    signing_result
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    put_varint(out, (u64::from(field) << 3) | u64::from(wire));
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            break;
        }
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
}
