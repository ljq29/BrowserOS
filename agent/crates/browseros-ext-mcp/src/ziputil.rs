//! Deterministic ZIP archive writer (method 8 raw DEFLATE) and SHA-256 helpers.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, bail};
use flate2::{Compression, write::DeflateEncoder};
use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(sha256_hex(&data))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn collect_files(root: &Path, max_files: usize) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    walk_files(root, root, &mut out, max_files)?;
    out.sort();
    Ok(out)
}

fn walk_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    max_files: usize,
) -> anyhow::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "node_modules" || name.starts_with(".staging") {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_files(root, &path, out, max_files)?;
        } else if ft.is_file() {
            out.push(path.strip_prefix(root)?.to_path_buf());
            if out.len() > max_files {
                bail!("archive exceeds maximum file count of {max_files}");
            }
        }
    }
    Ok(())
}

/// Writes a standard ZIP (UTF-8 names, raw DEFLATE entries, CRC-32).
pub fn write_zip_dir(
    source_dir: &Path,
    zip_path: &Path,
    extra_excludes: &[&str],
) -> anyhow::Result<(usize, u64, String)> {
    let files = collect_files(source_dir, 50_000)?;
    let mut output = Vec::new();
    let mut central = Vec::new();
    let mut count = 0u16;

    for rel in files {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if extra_excludes.contains(&rel_str.as_str())
            || rel_str.ends_with(".crx")
            || (zip_path
                .file_name()
                .is_some_and(|n| rel.file_name() == Some(n)))
        {
            continue;
        }
        let full = source_dir.join(&rel);
        let data = fs::read(&full).with_context(|| format!("cannot read {}", full.display()))?;
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&data)?;
        let compressed = enc.finish()?;
        if data.len() > u32::MAX as usize || compressed.len() > u32::MAX as usize {
            bail!("file too large to zip: {rel_str}");
        }
        let crc = crc32(&data);
        let offset = u32::try_from(output.len()).context("zip output exceeds 4 GiB")?;
        let name_bytes = rel_str.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).context("zip entry name too long")?;

        write_u32(&mut output, 0x0403_4b50);
        write_u16(&mut output, 20);
        write_u16(&mut output, 0x0800);
        write_u16(&mut output, 8);
        write_u16(&mut output, 0x0021);
        write_u16(&mut output, 0x5a21);
        write_u32(&mut output, crc);
        write_u32(&mut output, compressed.len() as u32);
        write_u32(&mut output, data.len() as u32);
        write_u16(&mut output, name_len);
        write_u16(&mut output, 0);
        output.extend_from_slice(name_bytes);
        output.extend_from_slice(&compressed);

        write_u32(&mut central, 0x0201_4b50);
        write_u16(&mut central, 20);
        write_u16(&mut central, 20);
        write_u16(&mut central, 0x0800);
        write_u16(&mut central, 8);
        write_u16(&mut central, 0x0021);
        write_u16(&mut central, 0x5a21);
        write_u32(&mut central, crc);
        write_u32(&mut central, compressed.len() as u32);
        write_u32(&mut central, data.len() as u32);
        write_u16(&mut central, name_len);
        write_u16(&mut central, 0);
        write_u16(&mut central, 0);
        write_u16(&mut central, 0);
        write_u16(&mut central, 0);
        write_u32(&mut central, 0);
        write_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
        count = count.checked_add(1).context("too many entries for zip32")?;
    }

    let central_offset = u32::try_from(output.len()).context("zip exceeds zip32 size")?;
    let central_size = u32::try_from(central.len()).context("central directory too large")?;
    let mut archive = output;
    archive.extend_from_slice(&central);
    write_u32(&mut archive, 0x0605_4b50);
    write_u16(&mut archive, 0);
    write_u16(&mut archive, 0);
    write_u16(&mut archive, count);
    write_u16(&mut archive, count);
    write_u32(&mut archive, central_size);
    write_u32(&mut archive, central_offset);
    write_u16(&mut archive, 0);

    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(zip_path, &archive)?;
    Ok((
        usize::from(count),
        archive.len() as u64,
        sha256_hex(&archive),
    ))
}

fn write_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}
