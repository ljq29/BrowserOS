import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const root = process.cwd();
const out = path.join(root, 'dist');
const staging = path.join(root, `.staging-${process.pid}`);

fs.rmSync(staging, { recursive: true, force: true });
fs.mkdirSync(staging, { recursive: true });

try {
  const copyEntry = (rel) => {
    const src = path.join(root, rel);
    if (!fs.existsSync(src)) return;
    const stat = fs.statSync(src);
    if (stat.isDirectory()) {
      for (const sub of fs.readdirSync(src)) copyEntry(path.join(rel, sub));
      return;
    }
    if (!stat.isFile()) return;
    if (rel.endsWith('.js')) {
      // Throws SyntaxError on invalid JavaScript before touching dist/.
      new vm.Script(fs.readFileSync(src, 'utf8'), { filename: src });
    }
    const dst = path.join(staging, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  };

  copyEntry('manifest.json');
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.isFile() && (entry.name.endsWith('.js') || entry.name.endsWith('.html'))) {
      copyEntry(entry.name);
    }
  }
  copyEntry('icons');

  const manifestPath = path.join(staging, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const extraPath = path.join(root, 'build-extra.json');
  if (fs.existsSync(extraPath)) {
    const extra = JSON.parse(fs.readFileSync(extraPath, 'utf8'));
    if (Array.isArray(extra.permissions)) {
      manifest.permissions = [...new Set([...(manifest.permissions || []), ...extra.permissions])];
    }
    if (Array.isArray(extra.host_permissions)) {
      manifest.host_permissions = [
        ...new Set([...(manifest.host_permissions || []), ...extra.host_permissions]),
      ];
    }
  }
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

  // Only after all syntax checks and JSON merges succeed do we update dist/.
  fs.mkdirSync(out, { recursive: true });
  for (const old of fs.readdirSync(out)) {
    fs.rmSync(path.join(out, old), { recursive: true, force: true });
  }
  for (const entry of fs.readdirSync(staging)) {
    fs.cpSync(path.join(staging, entry), path.join(out, entry), { recursive: true });
  }
  console.log('fixture build ok -> dist');
} finally {
  fs.rmSync(staging, { recursive: true, force: true });
}
