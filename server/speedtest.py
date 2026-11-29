#!/usr/bin/env python3
"""Lightweight local laptop <-> phone speed & latency test server (bound to 0.0.0.0:8765)."""

import http.server
import os
import socketserver
import urllib.parse

PORT = 8765
# Pre-generate 256KB of incompressible pseudo-random bytes so compression doesn't skew raw throughput
RAND_CHUNK = os.urandom(262144)

HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>EasyPan Speed Test</title>
<style>
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#f8fafc; padding:20px; }
  .wrap { max-width:480px; margin:0 auto; }
  h1 { font-size:24px; margin:0 0 4px; }
  .sub { color:#94a3b8; font-size:13px; margin-bottom:20px; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:16px; }
  .card { background:#1e293b; border-radius:14px; padding:14px; }
  .lbl { font-size:11px; color:#94a3b8; font-weight:700; letter-spacing:.05em; }
  .val { font-size:24px; font-weight:800; margin-top:4px; color:#38bdf8; }
  .unit { font-size:12px; color:#94a3b8; font-weight:500; }
  button { width:100%; padding:15px; border:0; border-radius:14px; background:#0ea5e9; color:#fff; font-size:16px; font-weight:700; cursor:pointer; }
  button:disabled { opacity:.5; }
  #log { margin-top:16px; background:#0f172a; border-radius:12px; padding:12px; font-family:monospace; font-size:12px; color:#cbd5e1; white-space:pre-wrap; min-height:110px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>EasyPan Speed Test</h1>
  <div class="sub">Direct Laptop &harr; Phone Bluetooth Link Test (incompressible data)</div>
  <div class="grid">
    <div class="card"><div class="lbl">IDLE PING</div><div class="val" id="ping">&mdash;</div></div>
    <div class="card"><div class="lbl">LOADED PING</div><div class="val" id="lping">&mdash;</div></div>
    <div class="card"><div class="lbl">DOWNLOAD</div><div class="val" id="down">&mdash;</div></div>
    <div class="card"><div class="lbl">UPLOAD</div><div class="val" id="up">&mdash;</div></div>
  </div>
  <button id="btn" onclick="runTest()">RUN SPEED TEST</button>
  <div id="log">Ready. Tap RUN SPEED TEST.</div>
</div>
<script>
const $ = id => document.getElementById(id);
function log(m){ $('log').textContent += '\\n' + m; }

async function measurePing(n=10) {
  const times = [];
  for (let i=0; i<n; i++) {
    const t0 = performance.now();
    await fetch('/ping?r=' + Math.random(), {cache:'no-store'});
    times.push(performance.now() - t0);
  }
  times.sort((a,b)=>a-b);
  const med = times[Math.floor(times.length/2)];
  const avg = times.reduce((a,b)=>a+b,0)/times.length;
  return {med, avg, min: times[0], max: times[times.length-1]};
}

async function runTest() {
  $('btn').disabled = true;
  $('log').textContent = 'Starting test...';
  $('ping').innerHTML = $('lping').innerHTML = $('down').innerHTML = $('up').innerHTML = '&mdash;';
  try {
    log('1/3 Testing idle ping (10x)...');
    const p = await measurePing(10);
    $('ping').innerHTML = p.med.toFixed(0) + ' <span class="unit">ms</span>';
    log(`Idle ping: median ${p.med.toFixed(1)}ms (min ${p.min.toFixed(1)}, max ${p.max.toFixed(1)})`);

    log('2/3 Testing download (1.5 MB) + loaded ping...');
    const t0 = performance.now();
    const downP = fetch('/down?bytes=1572864&r=' + Math.random(), {cache:'no-store'}).then(r => r.arrayBuffer());
    const lpingP = (async () => {
      await new Promise(r => setTimeout(r, 250));
      return measurePing(5);
    })();
    const [buf, lp] = await Promise.all([downP, lpingP]);
    const dt = (performance.now() - t0) / 1000;
    const downMbps = (buf.byteLength * 8) / (dt * 1e6);
    const downKBs = (buf.byteLength / 1024) / dt;
    $('down').innerHTML = downMbps.toFixed(2) + ' <span class="unit">Mbps</span>';
    $('lping').innerHTML = lp.med.toFixed(0) + ' <span class="unit">ms</span>';
    log(`Download: ${downMbps.toFixed(2)} Mbps (${downKBs.toFixed(0)} KB/s in ${dt.toFixed(2)}s)`);
    log(`Loaded ping (QoS): median ${lp.med.toFixed(1)}ms (max ${lp.max.toFixed(1)}ms)`);

    log('3/3 Testing upload (512 KB)...');
    const payload = new Uint8Array(524288);
    for (let i=0; i<payload.length; i+=65536) {
      crypto.getRandomValues(payload.subarray(i, Math.min(i+65536, payload.length)));
    }
    const u0 = performance.now();
    await fetch('/up?r=' + Math.random(), {method:'POST', body: payload, cache:'no-store'});
    const ut = (performance.now() - u0) / 1000;
    const upMbps = (payload.byteLength * 8) / (ut * 1e6);
    const upKBs = (payload.byteLength / 1024) / ut;
    $('up').innerHTML = upMbps.toFixed(2) + ' <span class="unit">Mbps</span>';
    log(`Upload: ${upMbps.toFixed(2)} Mbps (${upKBs.toFixed(0)} KB/s in ${ut.toFixed(2)}s)`);
    log('Done!');
  } catch (e) {
    log('ERROR: ' + e.message);
  } finally {
    $('btn').disabled = false;
  }
}
</script>
</body>
</html>
"""


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SpeedHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/ping":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"ok")
        elif parsed.path == "/down":
            qs = urllib.parse.parse_qs(parsed.query)
            total = min(int(qs.get("bytes", ["1572864"])[0]), 20 * 1024 * 1024)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            rem = total
            while rem > 0:
                n = min(rem, len(RAND_CHUNK))
                self.wfile.write(RAND_CHUNK[:n])
                rem -= n
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        rem = length
        while rem > 0:
            chunk = self.rfile.read(min(rem, 65536))
            if not chunk:
                break
            rem -= len(chunk)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b"ok")


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), SpeedHandler)
    print(f"EasyPan Speed Test listening on http://0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()
