import crypto from 'node:crypto';

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

export function startMjpegClient(url, headers = {}, onFrame) {
  const ac = new AbortController();
  const frames = [];
  const t0 = Date.now();
  let firstFrameAtMs = null;
  let error = null;
  let donePromise = null;

  donePromise = (async () => {
    try {
      const res = await fetch(url, { headers, signal: ac.signal });
      if (res.status !== 200) {
        error = new Error(`MJPEG HTTP status ${res.status}: ${await res.text()}`);
        return;
      }
      const contentType = res.headers.get('content-type') || '';
      if (!contentType.includes('multipart/x-mixed-replace')) {
        error = new Error(`Unexpected MJPEG content-type: ${contentType}`);
        return;
      }
      const reader = res.body.getReader();
      let buf = Buffer.alloc(0);
      while (!ac.signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        buf = buf.length ? Buffer.concat([buf, Buffer.from(value)]) : Buffer.from(value);
        while (true) {
          // Skip leading CRLF before boundary delimiter.
          while (buf.length >= 2 && buf[0] === 0x0d && buf[1] === 0x0a) buf = buf.subarray(2);
          if (buf.length < 2 || buf.toString('latin1', 0, 7) !== '--frame') break;
          const hdrEnd = buf.indexOf(Buffer.from('\r\n\r\n'));
          if (hdrEnd < 0) break;
          const hdrText = buf.toString('utf8', 0, hdrEnd);
          const clMatch = hdrText.match(/Content-Length:\s*(\d+)/i);
          if (!clMatch) throw new Error(`Missing Content-Length in MJPEG part: ${hdrText}`);
          const len = Number(clMatch[1]);
          const bodyStart = hdrEnd + 4;
          if (buf.length < bodyStart + len + 2) break;
          const jpeg = Buffer.from(buf.subarray(bodyStart, bodyStart + len));
          const seqMatch = hdrText.match(/X-Frame-Seq:\s*(\d+)/i);
          const tsMatch = hdrText.match(/X-Frame-Timestamp-Ms:\s*(\d+)/i);
          const seq = seqMatch ? Number(seqMatch[1]) : frames.length + 1;
          const timestampMs = tsMatch ? Number(tsMatch[1]) : Date.now();
          buf = buf.subarray(bodyStart + len);
          if (firstFrameAtMs === null) firstFrameAtMs = Date.now() - t0;
          const rec = {
            seq,
            timestampMs,
            receivedAtMs: Date.now(),
            bytes: jpeg.length,
            sha256: sha256(jpeg),
            validJpeg: jpeg[0] === 0xff && jpeg[1] === 0xd8,
          };
          frames.push(rec);
          if (onFrame) onFrame(rec);
        }
        // Bound local parser buffer to avoid unbounded growth if stream never sends boundary.
        if (buf.length > 8 * 1024 * 1024) throw new Error('MJPEG parser buffer exceeded 8 MiB');
      }
    } catch (e) {
      if (!ac.signal.aborted) error = e;
    }
  })();

  return {
    frames,
    get firstFrameMs() {
      return firstFrameAtMs;
    },
    get error() {
      return error;
    },
    get done() {
      return donePromise;
    },
    async close() {
      ac.abort();
      await Promise.race([donePromise, new Promise((r) => setTimeout(r, 3000))]);
    },
  };
}

export function startWsFrameClient(url, headers = {}) {
  // Use global WebSocket; when headers are needed callers pass token via URL query per spec.
  const ws = new WebSocket(url);
  const frames = [];
  let firstFrameAtMs = null;
  const t0 = Date.now();
  let error = null;

  const closed = new Promise((resolve) => {
    ws.addEventListener('close', () => resolve(), { once: true });
    ws.addEventListener('error', (e) => {
      error = error || new Error('WebSocket error');
      resolve();
    });
  });
  ws.addEventListener('message', (ev) => {
    try {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
      if (msg.type !== 'frame') return;
      const jpeg = Buffer.from(msg.dataBase64, 'base64');
      if (firstFrameAtMs === null) firstFrameAtMs = Date.now() - t0;
      frames.push({
        seq: msg.seq,
        timestampMs: msg.timestampMs,
        receivedAtMs: Date.now(),
        bytes: jpeg.length,
        width: msg.width,
        height: msg.height,
        target: msg.target,
        sha256: sha256(jpeg),
        validJpeg: jpeg[0] === 0xff && jpeg[1] === 0xd8,
      });
    } catch (e) {
      error = e;
    }
  });

  return {
    ws,
    frames,
    get firstFrameMs() {
      return firstFrameAtMs;
    },
    get error() {
      return error;
    },
    ready: new Promise((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', () => reject(new Error('WS connect failed')), { once: true });
    }),
    async close() {
      try {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.close(1000);
      } catch {
        // ignore
      }
      await Promise.race([closed, new Promise((r) => setTimeout(r, 3000))]);
    },
  };
}

export function summarizeFrames(frames, windowStartMs = null) {
  const list = windowStartMs === null ? frames : frames.filter((f) => f.receivedAtMs >= windowStartMs);
  if (!list.length) {
    return {
      count: 0,
      avgFps: 0,
      maxGapMs: null,
      uniqueRatio: 0,
      monotonicSeq: true,
      invalidJpegCount: 0,
      spanMs: 0,
    };
  }
  let maxGapMs = 0;
  let monotonicSeq = true;
  for (let i = 1; i < list.length; i++) {
    const gap = list[i].receivedAtMs - list[i - 1].receivedAtMs;
    if (gap > maxGapMs) maxGapMs = gap;
    if (list[i].seq <= list[i - 1].seq) monotonicSeq = false;
  }
  const unique = new Set(list.map((f) => f.sha256)).size;
  const spanMs = list[list.length - 1].receivedAtMs - list[0].receivedAtMs;
  const fpsSeconds = Math.max(spanMs / 1000, 0.001);
  return {
    count: list.length,
    avgFps: Math.round(((list.length - (list.length > 1 ? 1 : 0)) / fpsSeconds) * 100) / 100,
    maxGapMs,
    uniqueRatio: Math.round((unique / list.length) * 10000) / 10000,
    uniqueHashes: unique,
    monotonicSeq,
    invalidJpegCount: list.filter((f) => !f.validJpeg).length,
    spanMs,
  };
}
