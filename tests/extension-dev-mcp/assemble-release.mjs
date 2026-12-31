import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

function parseOpt(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i += 2) o[argv[i].replace(/^--/, '')] = argv[i + 1];
  return o;
}

function resolvePlatformDir(artifactsRoot, platform) {
  const candidates = [path.join(artifactsRoot, platform), path.join(artifactsRoot, `dist-${platform}`)];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isDirectory()) return c;
  }
  throw new Error(`Platform directory for ${platform} not found under ${artifactsRoot}`);
}

function findDetail(report, needle) {
  const r = report.results?.find((x) => x.name.includes(needle));
  return r ? r.detail : {};
}

export function assembleRelease({ artifactsRoot, outDir, versionTag, commit, platforms }) {
  const version = versionTag.replace(/^v/, '');
  fs.mkdirSync(outDir, { recursive: true });

  const stagedFiles = new Set();
  const platformSummaries = [];

  for (const platform of platforms) {
    const dir = resolvePlatformDir(artifactsRoot, platform);
    const metaPath = path.join(dir, 'artifact-metadata.json');
    const reportJsonSrc = path.join(dir, 'test-report-ci-release.json');
    const reportMdSrc = path.join(dir, 'test-report-ci-release.md');
    const smokeJsonSrc = path.join(dir, 'artifact-smoke.json');
    const smokeMdSrc = path.join(dir, 'artifact-smoke.md');

    for (const f of [metaPath, reportJsonSrc, reportMdSrc, smokeJsonSrc, smokeMdSrc]) {
      if (!fs.existsSync(f)) throw new Error(`Missing required file for ${platform}: ${f}`);
    }

    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (meta.version !== version) {
      throw new Error(`Version mismatch for ${platform}: metadata ${meta.version} != expected ${version}`);
    }
    if (meta.target !== platform) {
      throw new Error(`Platform mismatch in metadata: expected ${platform}, got ${meta.target}`);
    }
    if (meta.commitSha && commit && meta.commitSha.toLowerCase() !== commit.toLowerCase()) {
      throw new Error(`Commit mismatch for ${platform}: ${meta.commitSha} != ${commit}`);
    }

    const zipName = `browseros-ext-mcp-${versionTag}-${platform}.zip`;
    const zipSrc = path.join(dir, zipName);
    if (!fs.existsSync(zipSrc)) throw new Error(`Release ZIP missing for ${platform}: ${zipSrc}`);

    const report = JSON.parse(fs.readFileSync(reportJsonSrc, 'utf8'));
    if (report.failed !== 0 || report.total === 0 || report.passed !== report.total) {
      throw new Error(`Refusing release: E2E failed on ${platform} (${report.passed}/${report.total}, failed=${report.failed})`);
    }
    if (report.binarySha256 !== meta.binarySha256) {
      throw new Error(`E2E binary SHA256 does not match packaged binary on ${platform}`);
    }
    if (report.binaryTargetTriple && report.binaryTargetTriple !== meta.targetTriple) {
      throw new Error(`E2E binary target triple mismatch on ${platform}: ${report.binaryTargetTriple} != ${meta.targetTriple}`);
    }

    const smoke = JSON.parse(fs.readFileSync(smokeJsonSrc, 'utf8'));
    const zipSha = sha256File(zipSrc);
    if (smoke.passed !== true || smoke.zipSha256 !== zipSha || smoke.binarySha256Verified !== meta.binarySha256) {
      throw new Error(`Artifact smoke verification failed or mismatched on ${platform}`);
    }

    const copies = [
      [zipSrc, zipName],
      [metaPath, `artifact-metadata-${platform}.json`],
      [path.join(dir, 'sbom.cyclonedx.json'), `sbom.cyclonedx-${platform}.json`],
      [reportJsonSrc, `test-report-ci-release-${platform}.json`],
      [reportMdSrc, `test-report-ci-release-${platform}.md`],
      [smokeJsonSrc, `artifact-smoke-${platform}.json`],
      [smokeMdSrc, `artifact-smoke-${platform}.md`],
    ];
    for (const [src, destName] of copies) {
      if (!fs.existsSync(src)) throw new Error(`Sidecar missing for ${platform}: ${src}`);
      fs.copyFileSync(src, path.join(outDir, destName));
      stagedFiles.add(destName);
    }

    const proto = findDetail(report, 'auto discovery negotiates 2026-07-28');
    const stream30 = findDetail(report, '30s continuous');
    const slowClient = findDetail(report, 'slow TCP client');
    const cycles20 = findDetail(report, '20 consecutive start/stop');
    const restart = findDetail(report, 'in-flight commands settle');

    platformSummaries.push({
      platform,
      targetTriple: meta.targetTriple,
      peMachine: meta.peMachine || null,
      signingStatus: meta.signingStatus,
      binaryName: meta.binaryName,
      zipName,
      zipSizeBytes: fs.statSync(zipSrc).size,
      zipSha256: zipSha,
      binarySha256: meta.binarySha256,
      sbomSha256: sha256File(path.join(outDir, `sbom.cyclonedx-${platform}.json`)),
      sbomComponents: JSON.parse(fs.readFileSync(path.join(dir, 'sbom.cyclonedx.json'), 'utf8')).components?.length || 0,
      e2ePassed: report.passed,
      e2eTotal: report.total,
      e2eDurationMs: report.durationMs,
      testPlatform: report.platform,
      browserVersion: report.browserVersion,
      modernProtocol: proto.negotiated || '2026-07-28',
      stream: {
        firstFrameMjpegHeaderMs: stream30.firstFrameMs?.mjpegHeader ?? null,
        firstFrameMjpegQueryMs: stream30.firstFrameMs?.mjpegQuery ?? null,
        firstFrameWsQueryMs: stream30.firstFrameMs?.wsQueryToken ?? null,
        mjpegAvgFps: stream30.mjpegHeader?.avgFps ?? null,
        mjpegFrames: stream30.mjpegHeader?.count ?? null,
        wsAvgFps: stream30.wsQuery?.avgFps ?? null,
        wsFrames: stream30.wsQuery?.count ?? null,
        maxGapMs: stream30.globalMaxGapMs ?? {},
        mjpegUniqueRatio: stream30.mjpegHeader?.uniqueRatio ?? null,
        wsUniqueRatio: stream30.wsQuery?.uniqueRatio ?? null,
        slowClientHealthyFrames: slowClient.healthyFramesDuringStall ?? null,
        slowClientMaxGapMs: slowClient.healthyMaxGapMsDuringStall ?? null,
        slowClientRssGrowthBytes: slowClient.serverRssGrowthBytesDuringStall ?? null,
        cycles20ResidualStreams: cycles20.residualStreams ?? null,
        cycles20HandleDelta: cycles20.handleDelta ?? null,
        cycles20RssDeltaBytes: cycles20.rssDeltaBytes ?? null,
      },
      restart: {
        inFlightSettleMs: restart.inFlightSettleMsAfterKill ?? null,
        oldGeneration: restart.oldGeneration ?? null,
        newGeneration: restart.newGeneration ?? null,
      },
    });
  }

  const shaPath = path.join(outDir, 'SHA256SUMS.txt');
  const sorted = [...stagedFiles].sort();
  const sums = sorted.map((name) => `${sha256File(path.join(outDir, name))}  ${name}`).join('\n') + '\n';
  fs.writeFileSync(shaPath, sums);

  const summary = {
    version: versionTag.replace(/^v/, ''),
    releaseTag: versionTag,
    commitSha: commit,
    signingStatus: 'unsigned-development',
    generatedAt: new Date().toISOString(),
    platforms: platformSummaries,
    sha256SumsFile: 'SHA256SUMS.txt',
  };
  fs.writeFileSync(path.join(outDir, 'assembly-summary.json'), JSON.stringify(summary, null, 2) + '\n');
  const assets = [...sorted, 'SHA256SUMS.txt', 'RELEASE_NOTES.md'];
  fs.writeFileSync(path.join(outDir, 'assembled-assets.json'), JSON.stringify({ assets }, null, 2) + '\n');
  return summary;
}

function main() {
  const opts = parseOpt(process.argv.slice(2));
  const summary = assembleRelease({
    artifactsRoot: path.resolve(opts['artifacts-root'] || 'dist/raw'),
    outDir: path.resolve(opts['out-dir'] || 'dist/release'),
    versionTag: opts.version || 'v0.1.0-ext-dev.1',
    commit: opts.commit || process.env.GITHUB_SHA,
    platforms: (opts.platforms || 'windows-x64,windows-x86,linux-x64,macos-arm64,macos-x64').split(',').map((s) => s.trim()).filter(Boolean),
  });
  console.log(JSON.stringify({ ok: true, platforms: summary.platforms.map((p) => ({ platform: p.platform, zip: p.zipName, e2e: `${p.e2ePassed}/${p.e2eTotal}` })) }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
