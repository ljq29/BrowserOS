import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';

const sha256Hex = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

function gh(args, { allowFail = false } = {}) {
  const r = spawnSync('gh', args, { encoding: 'utf8', env: process.env });
  if (r.status !== 0) {
    if (allowFail) return null;
    throw new Error(`gh ${args.join(' ')} failed (code ${r.status}): ${(r.stderr || r.stdout || '').slice(0, 800)}`);
  }
  return r.stdout.trim();
}

function main() {
  const argv = process.argv.slice(2);
  const opts = {};
  for (let i = 0; i < argv.length; i += 2) opts[argv[i].replace(/^--/, '')] = argv[i + 1];

  const repo = opts.repo || process.env.GITHUB_REPOSITORY;
  const tag = opts.tag || 'v0.1.0-ext-dev.0';
  const dir = path.resolve(opts.dir || 'dist/release');
  const commit = opts.commit || process.env.GITHUB_SHA;
  const reportFile = opts.report || 'test-report-ci-release.json';
  const prerelease = (opts.prerelease ?? 'true') !== 'false';

  if (!repo) throw new Error('repo is required (or set GITHUB_REPOSITORY)');
  // Hard safety guard: this workflow/package must never publish to upstream browseros-ai/BrowserOS.
  if (repo.toLowerCase() === 'browseros-ai/browseros') {
    throw new Error('Refusing to publish extension-dev releases to upstream browseros-ai/BrowserOS');
  }
  if (!commit) throw new Error('commit sha required (or set GITHUB_SHA)');

  const reportPath = path.join(dir, reportFile);
  if (!fs.existsSync(reportPath)) throw new Error(`Required test report missing: ${reportPath}`);
  const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  if (report.failed !== 0 || report.total === 0 || report.passed !== report.total) {
    throw new Error(`Refusing to release: tests are not all green (${report.passed}/${report.total}, failed=${report.failed})`);
  }

  // Verify SHA256SUMS entries against actual files on disk before upload.
  const sumsPath = path.join(dir, 'SHA256SUMS.txt');
  if (!fs.existsSync(sumsPath)) throw new Error('SHA256SUMS.txt missing');
  const sumsLines = fs.readFileSync(sumsPath, 'utf8').trim().split('\n').filter(Boolean);
  for (const line of sumsLines) {
    const m = line.match(/^([0-9a-f]{64})\s+\*?(.+)$/);
    if (!m) throw new Error(`Malformed SHA256SUMS line: ${line}`);
    const full = path.join(dir, m[2]);
    if (!fs.existsSync(full)) throw new Error(`Checksum target missing: ${m[2]}`);
    const actual = sha256Hex(full);
    if (actual !== m[1]) throw new Error(`Checksum mismatch for ${m[2]}: expected ${m[1]}, got ${actual}`);
  }

  const zipFiles = fs.readdirSync(dir).filter((f) => f.endsWith('.zip'));
  if (zipFiles.length !== 1) throw new Error(`Expected exactly one release zip in ${dir}, found ${zipFiles.join(', ')}`);
  const assets = [
    path.join(dir, zipFiles[0]),
    sumsPath,
    path.join(dir, 'sbom.cyclonedx.json'),
    path.join(dir, 'artifact-metadata.json'),
    reportPath,
    path.join(dir, reportFile.replace(/\.json$/, '.md')),
  ];
  for (const a of assets) {
    if (!fs.existsSync(a) || fs.statSync(a).size === 0) throw new Error(`Asset missing or empty: ${a}`);
  }

  // Verify tag does not point to a different commit (never move tags forcibly).
  const existingTagRef = gh(['api', `repos/${repo}/git/ref/tags/${tag}`], { allowFail: true });
  if (existingTagRef) {
    let sha = JSON.parse(existingTagRef).object.sha;
    const objType = JSON.parse(existingTagRef).object.type;
    if (objType === 'tag') {
      const tagObj = gh(['api', `repos/${repo}/git/tags/${sha}`]);
      sha = JSON.parse(tagObj).object.sha;
    }
    if (sha.toLowerCase() !== commit.toLowerCase()) {
      throw new Error(`Tag ${tag} already exists at commit ${sha}, refusing to move it to ${commit}`);
    }
  }

  const existingRelease = gh(['release', 'view', tag, '--repo', repo, '--json', 'url,isDraft,tagName'], { allowFail: true });
  const title = opts.title || `BrowserOS Extension Dev MCP ${tag}`;
  const notesPath = path.join(dir, 'RELEASE_NOTES.md');

  if (existingRelease) {
    const editArgs = ['release', 'edit', tag, '--repo', repo, '--title', title, '--notes-file', notesPath];
    if (prerelease) editArgs.push('--prerelease');
    gh(editArgs);
    gh(['release', 'upload', tag, '--repo', repo, '--clobber', ...assets]);
    if (!prerelease) {
      // keep as normal release if prerelease=false
    }
    const publishArgs = ['release', 'edit', tag, '--repo', repo, '--draft=false'];
    if (prerelease) publishArgs.push('--prerelease');
    gh(publishArgs);
  } else {
    const createArgs = [
      'release', 'create', tag,
      '--repo', repo,
      '--title', title,
      '--notes-file', notesPath,
      '--target', commit,
      '--draft=false',
    ];
    if (prerelease) createArgs.push('--prerelease');
    createArgs.push(...assets);
    gh(createArgs);
  }

  const viewRaw = gh([
    'release', 'view', tag, '--repo', repo,
    '--json', 'url,isDraft,isPrerelease,tagName,targetCommitish,assets',
  ]);
  const view = JSON.parse(viewRaw);
  if (view.isDraft !== false) throw new Error(`Release is still draft after publish: ${JSON.stringify(view)}`);
  if (view.assets.length < assets.length) throw new Error(`Expected ${assets.length} assets on release, found ${view.assets.length}`);
  for (const a of view.assets) {
    if (!a.size || a.size <= 0) throw new Error(`Uploaded asset has zero size on GitHub: ${a.name}`);
  }
  const out = {
    releaseUrl: view.url,
    tagName: view.tagName,
    targetCommitish: view.targetCommitish,
    isDraft: view.isDraft,
    isPrerelease: view.isPrerelease,
    assets: view.assets.map((a) => ({ name: a.name, size: a.size, url: a.url || null })),
  };
  console.log(JSON.stringify(out, null, 2));
  fs.writeFileSync(path.join(dir, 'published-release.json'), JSON.stringify(out, null, 2) + '\n');
}

main();
