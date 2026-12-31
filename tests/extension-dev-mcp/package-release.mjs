import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

/** Pure-Node deterministic ZIP32 writer (method 8 DEFLATE, UTF-8 names). */
export function writeZipEntries(entries, zipPath) {
  const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of sorted) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data);
    const comp = zlib.deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0x0021, 10);
    local.writeUInt16LE(0x5a21, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBuf, comp);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    central.writeUInt32LE((((e.mode || 0o100644) << 16) >>> 0), 38);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(0x0021, 12);
    central.writeUInt16LE(0x5a21, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(comp.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += local.length + nameBuf.length + comp.length;
  }
  const centralBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  const zip = Buffer.concat([...locals, centralBuf, eocd]);
  fs.mkdirSync(path.dirname(zipPath), { recursive: true });
  fs.writeFileSync(zipPath, zip);
  return { sizeBytes: zip.length, sha256: sha256Hex(zip) };
}

function buildSbom(exePath, version, targetTriple) {
  const cargoToml = path.join(repoRoot, 'agent/Cargo.toml');
  const metaRaw = execFileSync('cargo', ['metadata', '--format-version', '1', '--manifest-path', cargoToml], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    cwd: path.join(repoRoot, 'agent'),
  });
  const meta = JSON.parse(metaRaw);
  const byId = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const rootPkg = meta.packages.find((p) => p.name === 'browseros-ext-mcp');
  if (!rootPkg) throw new Error('browseros-ext-mcp package not found in cargo metadata');
  const rootNode = meta.resolve.nodes.find((n) => n.id === rootPkg.id);
  const seen = new Set();
  const queue = [rootPkg.id];
  seen.add(rootPkg.id);
  while (queue.length) {
    const id = queue.shift();
    const node = nodes.get(id);
    if (!node) continue;
    for (const dep of node.deps || []) {
      const did = dep.pkg;
      if (!seen.has(did)) {
        seen.add(did);
        queue.push(did);
      }
    }
  }
  const components = [];
  for (const id of seen) {
    const pkg = byId.get(id);
    if (!pkg) continue;
    const purl = `pkg:cargo/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`;
    components.push({
      type: pkg.id === rootPkg.id ? 'application' : 'library',
      'bom-ref': purl,
      name: pkg.name,
      version: pkg.version,
      purl,
      licenses: pkg.license ? [{ license: { name: pkg.license } }] : [{ license: { name: 'NOASSERTION' } }],
      scope: pkg.id === rootPkg.id ? 'required' : 'required',
    });
  }
  components.sort((a, b) => a.name.localeCompare(b.name));
  const exeBuf = fs.readFileSync(exePath);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: 'browseros-ext-mcp',
        version,
        purl: `pkg:cargo/browseros-ext-mcp@${encodeURIComponent(version)}`,
        licenses: [{ license: { id: 'AGPL-3.0-or-later' } }],
      },
      properties: [
        { name: 'target_triple', value: targetTriple },
        { name: 'binary_sha256', value: sha256Hex(exeBuf) },
        { name: 'signing_status', value: 'unsigned-development' },
      ],
    },
    components,
  };
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--checksums-only')) {
    const idx = argv.indexOf('--out-dir');
    const outDir = path.resolve(idx >= 0 ? argv[idx + 1] : path.join(repoRoot, 'dist/release'));
    writeChecksums(outDir, null);
    console.log(`Updated ${path.join(outDir, 'SHA256SUMS.txt')}`);
    return;
  }
  const opts = {};
  for (let i = 0; i < argv.length; i += 2) {
    opts[argv[i].replace(/^--/, '')] = argv[i + 1];
  }
  const exePath = path.resolve(opts.exe);
  const outDir = path.resolve(opts['out-dir'] || path.join(repoRoot, 'dist/release'));
  const versionTag = opts.version || 'v0.1.0-ext-dev.0';
  const version = versionTag.replace(/^v/, '');
  const platform = opts.platform || 'windows-x64';
  const targetTriple = opts['target-triple'] || 'x86_64-pc-windows-msvc';
  const binaryName = platform.startsWith('windows') ? 'browseros-ext-mcp.exe' : 'browseros-ext-mcp';
  const commit = opts.commit || execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();

  if (!fs.existsSync(exePath)) throw new Error(`Built executable not found: ${exePath}`);
  fs.mkdirSync(outDir, { recursive: true });

  const verOut = execFileSync(exePath, ['--version'], { encoding: 'utf8' }).trim();
  if (!verOut.includes(version)) {
    throw new Error(`Binary --version (${verOut}) does not match expected version ${version}`);
  }

  const pkgName = `browseros-ext-mcp-${versionTag}-${platform}`;
  const zipPath = path.join(outDir, `${pkgName}.zip`);
  const readmeSrc = path.join(repoRoot, 'agent/crates/browseros-ext-mcp/README.md');
  const readme = fs.readFileSync(readmeSrc, 'utf8');
  const license = fs.readFileSync(path.join(repoRoot, 'LICENSE'));
  const sbom = buildSbom(exePath, version, targetTriple);
  const sbomBuf = Buffer.from(JSON.stringify(sbom, null, 2));

  const clientConfig = {
    mcpServers: {
      'browseros-ext-dev': {
        type: 'http',
        url: 'http://127.0.0.1:8788/mcp',
        headers: {
          Authorization: 'Bearer ${BROWSEROS_EXT_MCP_TOKEN}',
        },
      },
    },
  };
  const clientConfigBuf = Buffer.from(JSON.stringify(clientConfig, null, 2) + '\n');

  const thirdParty = [
    '# Third-Party Notices',
    '',
    'This package contains `browseros-ext-mcp`, licensed under AGPL-3.0-or-later (see `LICENSE`).',
    '',
    '- Rust crates used by this binary: exact versions and license expressions are listed in the bundled `sbom.cyclonedx.json` (generated from `cargo metadata` on Cargo.lock).',
    '- Chrome DevTools Protocol definitions referenced via the workspace `browseros-cdp` crate originate from the Chromium project, Copyright (c) The Chromium Authors. All rights reserved. Licensed under the BSD license (https://opensource.org/licenses/BSD-3-Clause).',
    '- `rmcp` Rust MCP SDK is used as an external crate dependency and is not vendored in source form in this crate.',
    '- No Chrome DevTools MCP source code was copied for this implementation.',
    '',
  ].join('\n');

  const exeBuf = fs.readFileSync(exePath);
  const exeSha = sha256Hex(exeBuf);
  let peMachine = null;
  if (targetTriple.includes('windows')) {
    if (exeBuf.length < 64 || exeBuf.readUInt16LE(0) !== 0x5a4d) throw new Error('Windows binary is not a PE file');
    const peOffset = exeBuf.readUInt32LE(0x3c);
    const machine = exeBuf.readUInt16LE(peOffset + 4);
    const expectedMachine = targetTriple.startsWith('i686') ? 0x014c : 0x8664;
    if (machine !== expectedMachine) {
      throw new Error(`PE machine 0x${machine.toString(16)} does not match target ${targetTriple} (expected 0x${expectedMachine.toString(16)})`);
    }
    peMachine = `0x${machine.toString(16).padStart(4, '0')}`;
  }
  const metadata = {
    peMachine,
    component: 'browseros-ext-mcp',
    version,
    releaseTag: versionTag,
    target: platform,
    targetTriple,
    commitSha: commit,
    binaryName,
    binarySha256: exeSha,
    binarySizeBytes: fs.statSync(exePath).size,
    signingStatus: opts['signing-status'] || 'unsigned-development',
    signatureNote: 'Development build; unsigned (no Authenticode / Apple Developer ID / GPG signing credentials were provided). Not represented as an officially signed release.',
    protocolVersions: ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'],
    createdAt: new Date().toISOString(),
  };
  const metaBuf = Buffer.from(JSON.stringify(metadata, null, 2) + '\n');

  const zipInfo = writeZipEntries(
    [
      { name: binaryName, mode: 0o100755, data: fs.readFileSync(exePath) },
      { name: 'README.md', data: Buffer.from(readme) },
      { name: 'client-config.example.json', data: clientConfigBuf },
      { name: 'LICENSE', data: license },
      { name: 'THIRD_PARTY_NOTICES.md', data: Buffer.from(thirdParty) },
      { name: 'artifact-metadata.json', data: metaBuf },
      { name: 'sbom.cyclonedx.json', data: sbomBuf },
    ],
    zipPath,
  );

  writeChecksums(outDir, zipPath);
  fs.writeFileSync(path.join(outDir, 'artifact-metadata.json'), metaBuf);
  fs.writeFileSync(path.join(outDir, 'sbom.cyclonedx.json'), sbomBuf);

  // Also emit ZIP as SBOM for external inspection (same file already inside zip).
  console.log(JSON.stringify({ zipPath, zipName: path.basename(zipPath), ...zipInfo, sbomComponentCount: componentsCount(sbom), metadata }, null, 2));
}

export function writeChecksums(outDir, onlyZipPath) {
  const shaFilePath = path.join(outDir, 'SHA256SUMS.txt');
  const filesToHash = [];
  if (onlyZipPath && fs.existsSync(onlyZipPath)) filesToHash.push(path.basename(onlyZipPath));
  for (const extra of fs.readdirSync(outDir).sort()) {
    if (extra.endsWith('.zip')) {
      if (!filesToHash.includes(extra)) filesToHash.push(extra);
    } else if ((extra.startsWith('test-report-') || extra.startsWith('artifact-smoke')) && (extra.endsWith('.json') || extra.endsWith('.md'))) {
      filesToHash.push(extra);
    }
  }
  const lines = filesToHash.map((f) => `${sha256Hex(fs.readFileSync(path.join(outDir, f)))}  ${f}`);
  fs.writeFileSync(shaFilePath, lines.join('\n') + '\n');
}

function componentsCount(sbom) {
  return sbom.components.length;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
