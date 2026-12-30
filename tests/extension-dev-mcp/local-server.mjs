import http from 'node:http';

const PAGE_HTML = `<!doctype html>
<html><head><meta charset="utf-8"><title>ExtDevMcp Local Test Page</title></head>
<body style="margin:0;background:#111;color:#fff;font-family:sans-serif">
<canvas id="c" width="960" height="600"></canvas>
<script>
const c = document.getElementById('c');
const ctx = c.getContext('2d');
let i = 0;
let lastDraw = 0;
function draw() {
  i++;
  lastDraw = performance.now();
  const t = lastDraw / 1000;
  ctx.fillStyle = 'hsl(' + ((i * 3) % 360) + ', 70%, 18%)';
  ctx.fillRect(0, 0, 960, 600);
  ctx.fillStyle = 'hsl(' + ((i * 9) % 360) + ', 90%, 58%)';
  ctx.beginPath();
  ctx.arc(480 + 360 * Math.sin(t * 2.4), 320 + 200 * Math.cos(t * 1.9), 75, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#fff';
  ctx.font = 'bold 36px sans-serif';
  ctx.fillText('frame ' + i + ' ' + Date.now(), 30, 70);
  ctx.font = '24px monospace';
  ctx.fillText('hue=' + ((i * 3) % 360) + ' angle=' + Math.sin(t).toFixed(4), 30, 120);
  requestAnimationFrame(draw);
}
requestAnimationFrame(draw);
// Watchdog keeps frames flowing if rAF gets throttled; normally rAF drives it.
setInterval(() => { if (performance.now() - lastDraw > 45) draw(); }, 50);
</script>
</body></html>`;

export async function startLocalServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = req.url || '/';
    requests.push({ method: req.method, url, at: Date.now() });
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }
    if (url.startsWith('/page') || url.startsWith('/anim')) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.writeHead(200);
      res.end(PAGE_HTML);
      return;
    }
    if (url.startsWith('/api/')) {
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Set-Cookie', 'fixture_session=server-set-cookie-secret; Path=/; HttpOnly');
      res.writeHead(200);
      res.end(
        JSON.stringify({
          ok: true,
          marker: 'local-api',
          endpoint: url.split('?')[0],
          nonce: Math.random().toString(36).slice(2),
          time: Date.now(),
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  return {
    port,
    origin: `http://127.0.0.1:${port}`,
    requests,
    async close() {
      await new Promise((r) => server.close(() => r()));
    },
  };
}
