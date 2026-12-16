// Test page served by the worker's fetch handler. `window.wtTests` is driven by Playwright.
export const testPage = `<!doctype html>
<meta charset="utf-8">
<title>WebTransport echo spike</title>
<style>body{font:14px system-ui;margin:2em}pre{background:#f4f4f4;padding:1em;white-space:pre-wrap}</style>
<h1>WebTransport echo</h1>
<p><label>URL <input id="url" size="40"></label>
<label>cert sha256 <input id="hash" size="50"></label>
<button id="run">Run all</button></p>
<pre id="out"></pre>
<script type="module">
const out = document.getElementById("out");
const log = (...a) => { out.textContent += a.join(" ") + "\\n"; console.log(...a); };
const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function options(hash) {
  return hash ? { serverCertificateHashes: [{ algorithm: "sha-256", value: b64ToBytes(hash) }] } : {};
}

async function withTimeout(p, ms, what) {
  let t;
  const timeout = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(what + " timed out after " + ms + " ms")), ms); });
  try { return await Promise.race([p, timeout]); } finally { clearTimeout(t); }
}

async function open(url, hash, timeoutMs = 10000) {
  const t0 = performance.now();
  const wt = new WebTransport(url, options(hash));
  wt.closed.catch(() => {});
  await withTimeout(wt.ready, timeoutMs, "transport.ready");
  return { wt, readyMs: performance.now() - t0 };
}

function prng(seed, n) {
  const a = new Uint8Array(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; a[i] = x & 0xff; }
  return a;
}

function equal(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

async function datagramSeries(wt, count, size, tag, gapMs = 2) {
  const writer = wt.datagrams.writable.getWriter();
  const reader = wt.datagrams.readable.getReader();
  const sentAt = new Map();
  const seen = [];
  const rtts = [];
  let corrupt = 0;
  const recv = (async () => {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      const v = new DataView(value.buffer, value.byteOffset, value.byteLength);
      const seq = v.getUint32(0);
      if (value[4] !== tag || !equal(value.subarray(5), prng(seq * 7 + tag, value.length - 5))) corrupt++;
      seen.push(seq);
      if (sentAt.has(seq)) rtts.push(performance.now() - sentAt.get(seq));
      if (seen.length >= count) return;
    }
  })();
  for (let seq = 0; seq < count; seq++) {
    const msg = new Uint8Array(size);
    new DataView(msg.buffer).setUint32(0, seq);
    msg[4] = tag;
    msg.set(prng(seq * 7 + tag, size - 5), 5);
    sentAt.set(seq, performance.now());
    await writer.write(msg);
    if (gapMs) await new Promise((r) => setTimeout(r, gapMs));
  }
  await Promise.race([recv, new Promise((r) => setTimeout(r, 2000))]);
  reader.releaseLock();
  writer.releaseLock();
  const unique = new Set(seen);
  let reordered = 0;
  for (let i = 1; i < seen.length; i++) if (seen[i] < seen[i - 1]) reordered++;
  rtts.sort((a, b) => a - b);
  const pct = (p) => rtts.length ? +rtts[Math.min(rtts.length - 1, Math.floor(rtts.length * p))].toFixed(2) : null;
  return { sent: count, size, received: seen.length, lost: count - unique.size, duplicates: seen.length - unique.size, reordered, corrupt, rttP50: pct(0.5), rttP95: pct(0.95) };
}

async function streamEcho(wt, bytes, seed, chunk = 16 * 1024) {
  const t0 = performance.now();
  const s = await wt.createBidirectionalStream();
  const data = prng(seed, bytes);
  const writer = s.writable.getWriter();
  const write = (async () => {
    for (let off = 0; off < data.length; off += chunk) await writer.write(data.subarray(off, off + chunk));
    await writer.close();
  })();
  const reader = s.readable.getReader();
  const got = new Uint8Array(bytes);
  let n = 0;
  let overflow = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (n + value.length > bytes) { overflow += value.length; continue; }
    got.set(value, n);
    n += value.length;
  }
  await write;
  const ms = performance.now() - t0;
  return { bytes, received: n, overflow, fin: true, match: n === bytes && equal(got, data), ms: +ms.toFixed(1), mbitPerS: +((bytes * 8) / (ms / 1000) / 1e6).toFixed(2) };
}

const tests = {
  async session(url, hash) {
    const { wt, readyMs } = await open(url, hash);
    wt.close({ closeCode: 0, reason: "done" });
    return { ok: true, readyMs: +readyMs.toFixed(1) };
  },
  async datagrams(url, hash, count = 100, size = 64) {
    const { wt, readyMs } = await open(url, hash);
    const max = wt.datagrams.maxDatagramSize;
    const first = await datagramSeries(wt, 1, size, 1, 0);
    const series = await datagramSeries(wt, count, size, 2);
    wt.close();
    return { ok: first.received === 1 && first.corrupt === 0, readyMs: +readyMs.toFixed(1), maxDatagramSize: max, first, series };
  },
  async stream(url, hash, bytes = 256 * 1024) {
    const { wt } = await open(url, hash);
    const r = await streamEcho(wt, bytes, 42);
    wt.close();
    return { ok: r.match, ...r };
  },
  async multiplex(url, hash) {
    const { wt } = await open(url, hash);
    const [a, b, d] = await Promise.all([streamEcho(wt, 64 * 1024, 1), streamEcho(wt, 96 * 1024, 2), datagramSeries(wt, 50, 200, 3)]);
    wt.close();
    return { ok: a.match && b.match && d.corrupt === 0 && d.received > 0, a, b, datagrams: d };
  },
  async isolation(url, hash) {
    const [x, y] = await Promise.all([open(url, hash), open(url, hash)]);
    const [rx, ry] = await Promise.all([datagramSeries(x.wt, 20, 100, 11), datagramSeries(y.wt, 20, 300, 22)]);
    const [sx, sy] = await Promise.all([streamEcho(x.wt, 32 * 1024, 5), streamEcho(y.wt, 48 * 1024, 6)]);
    x.wt.close(); y.wt.close();
    return { ok: rx.corrupt === 0 && ry.corrupt === 0 && rx.received > 0 && ry.received > 0 && sx.match && sy.match, x: { datagrams: rx, stream: sx }, y: { datagrams: ry, stream: sy } };
  },
  async closeReopen(url, hash) {
    const a = await open(url, hash);
    a.wt.close({ closeCode: 7, reason: "bye" });
    const closed = await withTimeout(a.wt.closed, 5000, "closed");
    const b = await open(url, hash);
    const r = await datagramSeries(b.wt, 5, 64, 9);
    b.wt.close();
    return { ok: r.received > 0, closed, second: { readyMs: +b.readyMs.toFixed(1), datagrams: r } };
  },
  async serverClose(url, hash) {
    const { wt } = await open(url, hash);
    const s = await streamEcho(wt, 32 * 1024, 77);
    const w = wt.datagrams.writable.getWriter();
    await w.write(new TextEncoder().encode("close-me"));
    w.releaseLock();
    const closed = await withTimeout(wt.closed, 5000, "closed");
    return { ok: s.match && closed.closeCode === 42 && closed.reason === "server bye", stream: s.match, closed };
  },
  async loss(url, hash) {
    const { wt, readyMs } = await open(url, hash, 15000);
    const r = await datagramSeries(wt, 5, 64, 4);
    wt.close();
    return { ok: r.received > 0, readyMs: +readyMs.toFixed(1), datagrams: r };
  },
};

// Measurements; not part of runAll. Durations come from the page URL (?seconds=) or defaults.
const sec = (d) => Number(new URLSearchParams(location.search).get("seconds") || d);
const measure = {
  async readySamples(url, hash, n = 20) {
    const ms = [];
    for (let i = 0; i < n; i++) { const { wt, readyMs } = await open(url, hash); ms.push(readyMs); wt.close(); await wt.closed.catch(() => {}); }
    ms.sort((a, b) => a - b);
    return { ok: true, n, p50: +ms[Math.floor(n / 2)].toFixed(1), p95: +ms[Math.min(n - 1, Math.floor(n * 0.95))].toFixed(1), min: +ms[0].toFixed(1), max: +ms[n - 1].toFixed(1) };
  },
  async rtt(url, hash) {
    const { wt } = await open(url, hash);
    const small = await datagramSeries(wt, 500, 64, 31, 5);
    const big = await datagramSeries(wt, 500, 1000, 32, 5);
    wt.close();
    return { ok: small.received > 0, small, big };
  },
  async throughput(url, hash) {
    const { wt } = await open(url, hash);
    const runs = [];
    for (const bytes of [256 * 1024, 1024 * 1024, 4 * 1024 * 1024]) runs.push(await streamEcho(wt, bytes, bytes & 0xffff, 64 * 1024));
    wt.close();
    return { ok: runs.every((r) => r.match), runs };
  },
  async longRun(url, hash) {
    const seconds = sec(180);
    const { wt } = await open(url, hash);
    let closedAt = null;
    const t0 = performance.now();
    wt.closed.then(() => { closedAt = (performance.now() - t0) / 1000; }, () => { closedAt = (performance.now() - t0) / 1000; });
    const windows = [];
    let streamsOk = 0, streamsFailed = 0;
    while (performance.now() - t0 < seconds * 1000 && closedAt === null) {
      try {
        const d = await datagramSeries(wt, 50, 200, 40 + (windows.length % 50), 100);
        windows.push({ atS: +((performance.now() - t0) / 1000).toFixed(1), received: d.received, lost: d.lost, rttP50: d.rttP50 });
        const s = await streamEcho(wt, 64 * 1024, windows.length);
        if (s.match) streamsOk++; else streamsFailed++;
      } catch (e) { streamsFailed++; break; }
    }
    const sent = windows.length * 50, received = windows.reduce((a, w) => a + w.received, 0);
    const lasted = (performance.now() - t0) / 1000;
    wt.close();
    return { ok: closedAt === null && lasted >= seconds, seconds, lastedS: +lasted.toFixed(1), closedAtS: closedAt, datagramsSent: sent, datagramsReceived: received, streamsOk, streamsFailed, windows: windows.filter((_, i) => i % 6 === 0) };
  },
  async idle(url, hash) {
    const seconds = sec(60);
    const { wt } = await open(url, hash);
    const t0 = performance.now();
    let closedAt = null, closeInfo = null;
    wt.closed.then((i) => { closedAt = (performance.now() - t0) / 1000; closeInfo = i; }, (e) => { closedAt = (performance.now() - t0) / 1000; closeInfo = String(e); });
    await new Promise((r) => setTimeout(r, seconds * 1000));
    let after = null;
    if (closedAt === null) { try { after = await datagramSeries(wt, 5, 64, 50, 10); } catch (e) { after = String(e); } }
    wt.close();
    return { ok: true, idleS: seconds, closedAtS: closedAt === null ? null : +closedAt.toFixed(1), closeInfo, afterIdle: after };
  },
};
Object.assign(tests, measure);

async function runAll(url, hash, lossUrl) {
  const results = {};
  for (const [name, fn] of Object.entries(tests)) {
    if (name in measure || (name === "loss" && !lossUrl)) continue;
    const t0 = performance.now();
    try {
      results[name] = await fn(name === "loss" ? lossUrl : url, hash);
    } catch (e) {
      results[name] = { ok: false, error: String(e && e.stack || e) };
    }
    results[name].ms = +(performance.now() - t0).toFixed(1);
    log(name, JSON.stringify(results[name]));
  }
  return results;
}

window.wtTests = { tests, runAll, open, datagramSeries, streamEcho };
const params = new URLSearchParams(location.search);
document.getElementById("url").value = params.get("url") || "https://127.0.0.1:4433/echo";
document.getElementById("run").onclick = async () => {
  let hash = document.getElementById("hash").value;
  if (!hash) { hash = (await (await fetch("/cert-hash")).json()).sha256; document.getElementById("hash").value = hash; }
  await runAll(document.getElementById("url").value, hash, params.get("loss"));
};
</script>
`;
