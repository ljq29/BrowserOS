import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const repoRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
const serverPkg = path.join(repoRoot, 'agent/apps/server/package.json');
const require = createRequire(serverPkg);

function officialEsmUrl(spec) {
  let p = require.resolve(spec);
  if (p.endsWith('.cjs')) p = p.replace(/index\.cjs$/, 'index.mjs');
  else p = p.replace(/[\\/]cjs[\\/]/, '/esm/');
  if (!fs.existsSync(p)) throw new Error(`Official ESM build not found for ${spec}: ${p}`);
  return pathToFileURL(p).href;
}

let cachedClients = null;
export async function loadOfficialClients() {
  if (cachedClients) return cachedClients;
  const v2 = await import(officialEsmUrl('@modelcontextprotocol/client'));
  const v1Client = await import(officialEsmUrl('@modelcontextprotocol/sdk/client/index.js'));
  const v1Http = await import(officialEsmUrl('@modelcontextprotocol/sdk/client/streamableHttp.js'));
  cachedClients = {
    v2: { Client: v2.Client, StreamableHTTPClientTransport: v2.StreamableHTTPClientTransport },
    v1: {
      Client: v1Client.Client,
      StreamableHTTPClientTransport: v1Http.StreamableHTTPClientTransport,
    },
  };
  return cachedClients;
}

export async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function waitFor(fn, { timeoutMs = 10000, intervalMs = 100, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      lastErr = e;
    }
    await sleep(intervalMs);
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? `: ${lastErr.message}` : ''}`);
}

export async function connectModernV2(url, token, mode = 'auto', extraHeaders = {}) {
  const { v2 } = await loadOfficialClients();
  const headers = { ...extraHeaders };
  if (token) headers.Authorization = `Bearer ${token}`;
  const transport = new v2.StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers },
  });
  const client = new v2.Client(
    { name: 'browseros-ext-e2e-modern', version: '1.0.0' },
    { versionNegotiation: { mode } },
  );
  await client.connect(transport);
  return { client, transport };
}

export async function connectLegacyV1(url, token, extraHeaders = {}) {
  const { v1 } = await loadOfficialClients();
  const observed = [];
  const wrappedFetch = async (input, init = {}) => {
    const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
    observed.push({
      method: init.method || (input instanceof Request ? input.method : 'GET'),
      hasSessionId: headers.has('mcp-session-id'),
      protocolVersion: headers.get('mcp-protocol-version'),
      hasAuthorization: headers.has('authorization'),
      hasQueryToken: new URL(typeof input === 'string' || input instanceof URL ? input : input.url).searchParams.has('token'),
    });
    return fetch(input, init);
  };
  const headers = { ...extraHeaders };
  if (token) headers.Authorization = `Bearer ${token}`;
  const transport = new v1.StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers },
    fetch: wrappedFetch,
  });
  const client = new v1.Client({ name: 'browseros-ext-e2e-legacy', version: '1.0.0' });
  await client.connect(transport);
  return { client, transport, observed };
}

export async function callTool(client, name, args = {}, timeoutMs = 60000) {
  const p = client.callTool({ name, arguments: args });
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`tools/call ${name} timed out after ${timeoutMs}ms`)), timeoutMs);
  });
  try {
    const res = await Promise.race([p, timeout]);
    let sc = res.structuredContent ?? null;
    const textBlocks = (res.content || []).filter((c) => c.type === 'text').map((c) => c.text || '');
    if (!sc && textBlocks.length) {
      try {
        sc = JSON.parse(textBlocks[0]);
      } catch {
        sc = null;
      }
    }
    return {
      isError: !!res.isError,
      sc,
      content: res.content || [],
      text: textBlocks.join('\n'),
    };
  } finally {
    clearTimeout(timer);
  }
}

export function assertToolOk(r, label = 'tool') {
  if (r.isError || !r.sc || r.sc.ok === false) {
    throw new Error(`${label} failed: isError=${r.isError} body=${JSON.stringify(r.sc || r.text).slice(0, 1500)}`);
  }
  return r.sc;
}

export function assert(cond, message) {
  if (!cond) throw new Error(`Assertion failed: ${message}`);
}

export function getProcessStats(pid) {
  if (process.platform === 'win32') {
    const out = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-Command', `(Get-Process -Id ${pid}).WorkingSet64.ToString() + ',' + (Get-Process -Id ${pid}).HandleCount.ToString()`],
      { encoding: 'utf8', timeout: 15000 },
    ).trim();
    const [rss, handles] = out.split(',').map((x) => Number(x.trim()));
    return { rssBytes: rss, handles };
  }
  if (process.platform === 'linux') {
    const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = status.match(/VmRSS:\s+(\d+)\s+kB/);
    let handles = -1;
    try { handles = fs.readdirSync(`/proc/${pid}/fd`).length; } catch {}
    return { rssBytes: m ? Number(m[1]) * 1024 : 0, handles };
  }
  const rssOut = execFileSync('ps', ['-o', 'rss=', '-p', String(pid)], { encoding: 'utf8', timeout: 15000 }).trim();
  let handles = -1;
  try {
    const out = execFileSync('lsof', ['-p', String(pid), '-F', 'f'], { encoding: 'utf8', timeout: 20000 });
    handles = out.split('\n').filter((l) => l.startsWith('f')).length;
  } catch {}
  return { rssBytes: Number(rssOut || 0) * 1024, handles };
}

export async function launchBrowser({ browserExe, profileDir, port, headless = true, noSandbox = true }) {
  fs.rmSync(profileDir, { recursive: true, force: true });
  fs.mkdirSync(profileDir, { recursive: true });
  const args = [
    ...(headless ? ['--headless=new'] : []),
    ...(noSandbox ? ['--no-sandbox'] : []),
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-features=CalculateNativeWinOcclusion',
    '--disable-browseros-server',
    '--disable-browseros-server-updater',
    '--enable-unsafe-extension-debugging',
    `--user-data-dir=${profileDir}`,
    '--remote-debugging-port=0',
    'about:blank',
  ];
  const logPath = path.join(profileDir, 'browser-stderr.log');
  const fd = fs.openSync(logPath, 'w');
  const proc = spawn(browserExe, args, { stdio: ['ignore', fd, fd], windowsHide: true });
  fs.closeSync(fd);

  const actualPort = await waitFor(
    () => {
      if (!fs.existsSync(logPath)) return false;
      const txt = fs.readFileSync(logPath, 'utf8');
      const m = txt.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      return m ? Number(m[1]) : false;
    },
    { timeoutMs: 30000, label: 'DevTools listening line in browser stderr log' },
  );

  const versionInfo = await waitFor(
    async () => {
      try {
        const r = await fetch(`http://127.0.0.1:${actualPort}/json/version`);
        return r.ok ? await r.json() : false;
      } catch {
        return false;
      }
    },
    { timeoutMs: 20000, intervalMs: 100, label: '/json/version ready' },
  );
  const cdp = await createRawCdpClient(versionInfo.webSocketDebuggerUrl);
  return { proc, pid: proc.pid, port: actualPort, profileDir, logPath, versionInfo, cdp };
}

export function createRawCdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    ws.addEventListener('open', () => {
      resolve({
        ws,
        send(method, params = {}, sessionId) {
          return new Promise((res, rej) => {
            const id = nextId++;
            pending.set(id, { res, rej });
            ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
          });
        },
        close() {
          try {
            ws.close();
          } catch {
            // ignore
          }
        },
      });
    });
    ws.addEventListener('error', (e) => reject(new Error('raw CDP ws error: ' + (e.message || 'unknown'))));
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data));
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(JSON.stringify(msg.error)));
        else res(msg.result);
      }
    });
  });
}

export async function startMcpServer({
  binary,
  workDir,
  port,
  token,
  cdpPort,
  authorizedDirs = [],
  artifactDir,
  extraArgs = [],
  extraEnv = {},
}) {
  fs.mkdirSync(workDir, { recursive: true });
  const artDir = artifactDir || path.join(workDir, 'artifacts');
  fs.mkdirSync(artDir, { recursive: true });
  const args = [
    '--bind',
    '127.0.0.1',
    '--port',
    String(port),
    '--mcp-path',
    '/mcp',
    '--artifact-dir',
    artDir,
    '--cdp-port',
    String(cdpPort),
    ...authorizedDirs.flatMap((d) => ['--authorized-dir', d]),
    ...extraArgs,
  ];
  const stderrPath = path.join(workDir, 'server-stderr.log');
  const stdoutPath = path.join(workDir, 'server-stdout.log');
  const errFd = fs.openSync(stderrPath, 'w');
  const outFd = fs.openSync(stdoutPath, 'w');
  const proc = spawn(binary, args, {
    env: { ...process.env, BROWSEROS_EXT_MCP_TOKEN: token, ...extraEnv },
    stdio: ['ignore', outFd, errFd],
    windowsHide: true,
  });
  fs.closeSync(errFd);
  fs.closeSync(outFd);
  const baseUrl = `http://127.0.0.1:${port}`;
  const mcpUrl = `${baseUrl}/mcp`;

  await waitFor(
    async () => {
      if (proc.exitCode !== null || proc.signalCode !== null) return false;
      try {
        const r = await fetch(`${baseUrl}/healthz`);
        return r.status === 200;
      } catch {
        return false;
      }
    },
    { timeoutMs: 30000, intervalMs: 100, label: `server ${port} /healthz` },
  );

  return {
    proc,
    pid: proc.pid,
    port,
    baseUrl,
    mcpUrl,
    token,
    stderrPath,
    stdoutPath,
    readStderr: () => (fs.existsSync(stderrPath) ? fs.readFileSync(stderrPath, 'utf8') : ''),
    async stop({ timeoutMs = 8000 } = {}) {
      if (proc.exitCode !== null || proc.signalCode !== null) return proc.exitCode;
      if (process.platform === "win32") {
        try {
          execFileSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
        } catch {
          try { proc.kill("SIGKILL"); } catch {}
        }
      } else {
        try { proc.kill("SIGTERM"); } catch {}
      }
      const deadline = Date.now() + timeoutMs;
      while (proc.exitCode === null && proc.signalCode === null && Date.now() < deadline) await sleep(100);
      if (proc.exitCode === null && proc.signalCode === null && process.platform !== "win32") {
        try { proc.kill("SIGKILL"); } catch {}
        await sleep(200);
      }
      return proc.exitCode;
    },
  };
}

export function copyDir(src, dst) {
  fs.cpSync(src, dst, { recursive: true });
}

import http from 'node:http';

export function httpRaw({ port, method = 'GET', path: reqPath = '/mcp', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method, path: reqPath, headers: { ...headers } },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: buf.toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}
