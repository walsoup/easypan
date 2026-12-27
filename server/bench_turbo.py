#!/usr/bin/env python3
"""Real-world benchmark for EasyPan Turbo (stdlib only + installed ffmpeg & Edge/Chrome).

Measures:
  1. >=5 varied public web pages: headless mobile Edge/Chrome compressed transfer bytes
     (CDP Network.loadingFinished encodedDataLength) vs Turbo simplified HTML + all
     rewritten page images (HTTP + EasyPan frame/stream-deflate wire bytes).
  2. >=8 varied public images: original transfer bytes vs Turbo WebP/AVIF (Balanced & Low).
  3. >=2 freely licensed videos: source resolution/bitrate/bytes vs Turbo streaming
     fragmented MP4 (Balanced H.264, Low H.264, Balanced AV1), reporting TTFB,
     transcode speed relative to real time, and byte reduction.

Clearly separates byte reduction, visual quality loss, and Bluetooth radio speed
(radio speed is NOT measured here; no phone is attached).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import html
import json
import math
import os
import re
import shutil
import statistics
import struct
import subprocess
import tempfile
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import easypan_server as srv
import turbo

turbo._log = lambda msg: None

BROWSER_UA = (
    "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36"
)

PAGES = [
    ("Hacker News (lightweight)", "https://news.ycombinator.com/"),
    ("Python asyncio docs", "https://docs.python.org/3/library/asyncio.html"),
    ("MDN HTTP overview", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview"),
    ("Ars Technica", "https://arstechnica.com/"),
    ("The Guardian Tech", "https://www.theguardian.com/technology"),
    ("Wikipedia: Bluetooth", "https://en.wikipedia.org/wiki/Bluetooth"),
]

IMAGES = [
    ("MDN grapefruit 332px (small JPG)", "https://interactive-examples.mdn.mozilla.net/media/cc0-images/grapefruit-slice-332-332.jpg"),
    ("MDN painted hand 298px (JPG)", "https://interactive-examples.mdn.mozilla.net/media/cc0-images/painted-hand-298-332.jpg"),
    ("MDN lizard graphic (small PNG)", "https://interactive-examples.mdn.mozilla.net/media/examples/lizard.png"),
    ("Picsum dog 1200px (JPEG)", "https://picsum.photos/id/237/1200/800.jpg"),
    ("Picsum pug 1600px (JPEG)", "https://picsum.photos/id/1025/1600/1066.jpg"),
    ("Picsum forest 1600px (JPEG)", "https://picsum.photos/id/1043/1600/1066.jpg"),
    ("Picsum mountain 1400px (JPEG)", "https://picsum.photos/id/1015/1400/933.jpg"),
    ("Picsum bridge 1600px (JPEG)", "https://picsum.photos/id/1039/1600/1066.jpg"),
    ("Wikimedia RGBA dice (PNG)", "https://upload.wikimedia.org/wikipedia/commons/4/47/PNG_transparency_demonstration_1.png"),
]

VIDEOS = [
    ("MDN CC0 Flower (MP4)", "https://interactive-examples.mdn.mozilla.net/media/cc0-videos/flower.mp4"),
    ("Sintel 720p 10s (CC-BY MP4)", "https://test-videos.co.uk/vids/sintel/mp4/h264/720/Sintel_720_10s_5MB.mp4"),
    ("Jellyfish 720p 10s (CC-BY MP4)", "https://test-videos.co.uk/vids/jellyfish/mp4/h264/720/Jellyfish_720_10s_5MB.mp4"),
]


def easypan_wire_bytes(http_bytes: bytes, *, stream_deflate: bool = True) -> int:
    """Exact bytes on the EasyPan wire (including 8-byte frame headers + streaming deflate)."""
    w = srv.PriorityFrameWriter(None)
    w.stream_deflate_enabled = stream_deflate
    w.enqueue_tcp(1, http_bytes)
    total = 0
    while (frame := w._pop_next()) is not None:
        total += len(frame)
    w.close_streams()
    return total


def https_frame_overhead(encoded_bytes: int, num_requests: int = 1) -> int:
    """EasyPan frame overhead for encrypted HTTPS bytes (8B per <=8192B chunk + 14B open/close)."""
    chunks = max(num_requests, math.ceil(encoded_bytes / srv.MAX_TCP_CHUNK))
    return encoded_bytes + chunks * srv.FRAME_HDR.size


# ---------------------------------------------------------------------------
# Minimal stdlib CDP WebSocket client for fair mobile-browser baseline
# ---------------------------------------------------------------------------

class _MiniWs:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.r = reader
        self.w = writer

    @classmethod
    async def connect(cls, ws_url: str) -> "_MiniWs":
        u = urllib.parse.urlsplit(ws_url)
        host = u.hostname or "127.0.0.1"
        port = u.port or 80
        path = u.path + (f"?{u.query}" if u.query else "")
        r, w = await asyncio.open_connection(host, port)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        w.write(req)
        await w.drain()
        hdr = await r.readuntil(b"\r\n\r\n")
        if b"101" not in hdr.split(b"\r\n", 1)[0]:
            w.close()
            raise RuntimeError(f"WS handshake failed: {hdr[:120]!r}")
        return cls(r, w)

    async def send_json(self, obj: Dict[str, Any]) -> None:
        data = json.dumps(obj).encode("utf-8")
        mask = os.urandom(4)
        n = len(data)
        hdr = bytearray([0x81])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack("!H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack("!Q", n)
        hdr += mask
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.w.write(bytes(hdr) + masked)
        await self.w.drain()

    async def recv_json(self, timeout: float = 10.0) -> Optional[Dict[str, Any]]:
        while True:
            b2 = await asyncio.wait_for(self.r.readexactly(2), timeout=timeout)
            opcode = b2[0] & 0x0F
            masked = bool(b2[1] & 0x80)
            length = b2[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", await asyncio.wait_for(self.r.readexactly(2), timeout=timeout))[0]
            elif length == 127:
                length = struct.unpack("!Q", await asyncio.wait_for(self.r.readexactly(8), timeout=timeout))[0]
            mask = await asyncio.wait_for(self.r.readexactly(4), timeout=timeout) if masked else b""
            payload = await asyncio.wait_for(self.r.readexactly(length), timeout=timeout)
            if masked:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode == 0x8:
                return None
            if opcode == 0x9:  # ping -> pong
                continue
            if opcode == 0x1:
                return json.loads(payload.decode("utf-8", errors="replace"))

    def close(self) -> None:
        try:
            self.w.close()
        except Exception:
            pass


async def measure_mobile_browser_page(browser_path: str, url: str, timeout: float = 22.0) -> Tuple[int, int, int]:
    """Return (encoded_transfer_bytes, resource_count, visible_text_chars) from real headless mobile browser."""
    tmp = tempfile.mkdtemp(prefix="easypan-bench-cdp-")
    proc = await asyncio.create_subprocess_exec(
        browser_path,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--remote-debugging-port=0",
        f"--user-data-dir={tmp}",
        "about:blank",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    ws: Optional[_MiniWs] = None
    try:
        dap = os.path.join(tmp, "DevToolsActivePort")
        port: Optional[int] = None
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if os.path.isfile(dap):
                try:
                    lines = open(dap, "r", encoding="ascii").read().strip().splitlines()
                    if lines and lines[0].isdigit():
                        port = int(lines[0])
                        break
                except OSError:
                    pass
            await asyncio.sleep(0.1)
        if not port:
            raise RuntimeError("DevToolsActivePort did not appear")

        # Query /json to find the page target websocket (DevTools ignores Connection: close).
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"GET /json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        await w.drain()
        raw_hdr = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)
        cl = 0
        for ln in raw_hdr.decode("latin-1").split("\r\n")[1:]:
            if ln.lower().startswith("content-length:"):
                cl = int(ln.split(":", 1)[1].strip())
        raw_body = await asyncio.wait_for(r.readexactly(cl), timeout=5.0)
        w.close()
        targets = json.loads(raw_body.decode("utf-8"))
        page_ws = next(t["webSocketDebuggerUrl"] for t in targets if t.get("type") == "page")

        ws = await _MiniWs.connect(page_ws)
        msg_id = 0

        async def call(method: str, params: Optional[Dict[str, Any]] = None) -> None:
            nonlocal msg_id
            msg_id += 1
            await ws.send_json({"id": msg_id, "method": method, "params": params or {}})

        await call("Network.enable")
        await call("Network.setCacheDisabled", {"cacheDisabled": True})
        await call("Page.enable")
        await call("Emulation.setDeviceMetricsOverride", {
            "width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True,
        })
        await call("Emulation.setUserAgentOverride", {"userAgent": BROWSER_UA})
        await call("Page.navigate", {"url": url})

        total_bytes = 0
        req_count = 0
        loaded_at: Optional[float] = None
        end_at = time.monotonic() + timeout
        while time.monotonic() < end_at:
            rem = end_at - time.monotonic()
            if loaded_at is not None:
                rem = min(rem, max(0.05, loaded_at + 1.2 - time.monotonic()))
                if time.monotonic() >= loaded_at + 1.2:
                    break
            try:
                ev = await ws.recv_json(timeout=rem)
            except asyncio.TimeoutError:
                break
            if ev is None:
                break
            method = ev.get("method")
            if method == "Network.loadingFinished":
                enc = int(ev.get("params", {}).get("encodedDataLength", 0) or 0)
                if enc > 0:
                    total_bytes += enc
                    req_count += 1
            elif method == "Page.loadEventFired":
                loaded_at = time.monotonic()
        # Visible text, so a page Turbo mangled cannot pass as a great ratio.
        text_chars = 0
        await call("Runtime.evaluate", {
            "expression": "document.body.innerText.replace(/\\s+/g,'').length", "returnByValue": True,
        })
        want = msg_id
        try:
            while (ev := await ws.recv_json(timeout=5.0)) is not None:
                if ev.get("id") == want:
                    text_chars = int(ev.get("result", {}).get("result", {}).get("value") or 0)
                    break
        except asyncio.TimeoutError:
            pass
        return total_bytes, req_count, text_chars
    finally:
        if ws is not None:
            ws.close()
        if proc.returncode is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            else:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


async def turbo_raw_get(
    port: int, path: str, accept: str = "*/*", timeout: float = 60.0
) -> Tuple[int, bytes, bytes, float, float]:
    """Fetch from local TurboServer -> (status, raw_http_response, body, ttfb_s, total_s)."""
    t0 = time.perf_counter()
    r, w = await asyncio.open_connection("127.0.0.1", port)
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: 10.200.0.1\r\n"
        f"Accept: {accept}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1")
    w.write(req)
    await w.drain()

    buf = bytearray()
    ttfb = 0.0
    try:
        while True:
            chunk = await asyncio.wait_for(r.read(32768), timeout=timeout)
            if not chunk:
                break
            if ttfb == 0.0:
                ttfb = time.perf_counter() - t0
            buf += chunk
    finally:
        w.close()
    total_s = time.perf_counter() - t0

    raw = bytes(buf)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", errors="replace").split("\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) >= 2 else 0
    # Unchunk body if Transfer-Encoding: chunked
    if b"transfer-encoding: chunked" in head.lower():
        body = _unchunk(body)
    return status, raw, body, ttfb, total_s


def _unchunk(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(data):
        nl = data.find(b"\r\n", pos)
        if nl == -1:
            break
        sz_s = data[pos:nl].split(b";", 1)[0].strip()
        if not sz_s:
            pos = nl + 2
            continue
        sz = int(sz_s, 16)
        pos = nl + 2
        if sz == 0:
            break
        out += data[pos : pos + sz]
        pos += sz + 2
    return bytes(out)


def ffprobe_info(path_or_bytes: bytes) -> Dict[str, Any]:
    ffp = shutil.which("ffprobe")
    if not ffp:
        return {}
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
        fh.write(path_or_bytes)
        tmp = fh.name
    try:
        p = subprocess.run(
            [ffp, "-v", "error", "-show_format", "-show_streams", "-of", "json", tmp],
            capture_output=True, timeout=15,
        )
        if p.returncode != 0:
            return {}
        info = json.loads(p.stdout.decode("utf-8", errors="replace"))
        vstream = next((s for s in info.get("streams", []) if s.get("codec_type") == "video"), {})
        fmt = info.get("format", {})
        dur = float(fmt.get("duration") or vstream.get("duration") or 0.0)
        br = int(fmt.get("bit_rate") or 0)
        if br == 0 and dur > 0:
            br = int(len(path_or_bytes) * 8 / dur)
        return {
            "width": int(vstream.get("width") or 0),
            "height": int(vstream.get("height") or 0),
            "duration": dur,
            "bitrate_kbps": br / 1000.0,
            "codec": vstream.get("codec_name", "?"),
        }
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


async def run_benchmark(save_dir: Optional[str] = None) -> None:
    caps = await asyncio.to_thread(turbo.probe_tools)
    print("EasyPan Turbo Real-World Benchmark")
    print("Tools:", ", ".join(f"{k}={v}" for k, v in caps.summary_rows()))
    print("Note: Measures real byte reduction & PC transcode speed. Bluetooth radio throughput is NOT measured (no phone attached).")
    print()

    srv_turbo = turbo.TurboServer(capabilities=caps)
    await srv_turbo.start()
    client = turbo.GuardedHttpClient()
    if save_dir:
        os.makedirs(save_dir, exist_ok=True)

    try:
        # ---------------- 1. PAGES ----------------
        print("=== 1. PUBLIC WEB PAGES (Mobile Browser Compressed Baseline vs Turbo Balanced) ===")
        print(f"{'Page':<28} | {'Browser KB':>10} | {'Turbo KB*':>9} | {'Imgs':>7} | {'Ratio':>6} | {'Text':>5} | Notes")
        print("-" * 98)
        page_ratios: List[float] = []
        saved_html = False
        for label, url in PAGES:
            try:
                if caps.browser:
                    orig_encoded, orig_reqs, orig_text = await measure_mobile_browser_page(caps.browser, url)
                    orig_wire = https_frame_overhead(orig_encoded, orig_reqs)
                else:
                    r = await client.fetch(url)
                    orig_wire = https_frame_overhead(r.wire_bytes, 1)
                    orig_reqs, orig_text = 1, 0

                u_q = urllib.parse.quote(url, safe="")
                st, raw_http, html_body, _ttfb, _dt = await turbo_raw_get(
                    srv_turbo.port, f"/p?u={u_q}&m=balanced", accept="text/html"
                )
                if st != 200:
                    print(f"{label:<28} | {'ERR':>10} | {st:>9} |    0 |      - | HTTP {st}")
                    continue

                if save_dir and not saved_html and "mozilla" in url:
                    open(os.path.join(save_dir, "sample_mdn.html"), "wb").write(html_body)
                    saved_html = True

                turbo_wire = easypan_wire_bytes(raw_http, stream_deflate=True)
                img_paths = list(dict.fromkeys(re.findall(rb'src="(/i\?u=[^"]+)"', html_body)))
                sem = asyncio.Semaphore(4)

                async def fetch_img(ipath_b: bytes) -> int:
                    ipath = ipath_b.decode("ascii").replace("&amp;", "&")
                    async with sem:
                        try:
                            ist, iraw, _ibody, _, _ = await turbo_raw_get(
                                srv_turbo.port, ipath,
                                accept="image/avif,image/webp,image/*,*/*;q=0.8",
                                timeout=90.0,
                            )
                            return easypan_wire_bytes(iraw, stream_deflate=True) if ist == 200 else 0
                        except Exception:
                            return 0

                img_sizes = await asyncio.gather(*(fetch_img(p) for p in img_paths))
                img_fetched = sum(1 for s in img_sizes if s > 0)
                turbo_wire += sum(img_sizes)

                ratio = orig_wire / max(1, turbo_wire)
                page_ratios.append(ratio)
                article = html_body.partition(b"<article>")[2].rpartition(b"</article>")[0].decode("utf-8", "replace")
                text = re.sub(r"\s+", "", html.unescape(re.sub(r"<[^>]*>", "", article)))
                kept = f"{100 * len(text) / orig_text:.0f}%" if orig_text else "?"
                imgs = f"{img_fetched}/{len(img_paths)}"
                note = f"{orig_reqs} reqs (mobile CDP)" if caps.browser else "HTML-only fallback"
                print(
                    f"{label:<28} | {orig_wire/1024:>10.1f} | {turbo_wire/1024:>9.1f} | "
                    f"{imgs:>7} | {ratio:>5.2f}x | {kept:>5} | {note}",
                    flush=True,
                )
            except Exception as exc:
                print(f"{label:<28} | {'ERR':>10} | {'-':>9} |    0 |      - | {type(exc).__name__}: {exc}")

        if page_ratios:
            print(
                f"Pages summary ({len(page_ratios)} ok): "
                f"median={statistics.median(page_ratios):.2f}x, worst={min(page_ratios):.2f}x, best={max(page_ratios):.2f}x"
            )
        print()

        # ---------------- 2. IMAGES ----------------
        print("=== 2. PUBLIC IMAGES (Original Transfer vs Turbo WebP / AVIF, incl. HTTP & Frame Headers) ===")
        print(f"{'Image':<30} | {'Orig KB':>8} | {'WebP KB':>8} | {'AVIF KB':>8} | {'Low KB':>8} | {'WebP x':>6} | {'AVIF x':>6}")
        print("-" * 96)
        webp_ratios: List[float] = []
        avif_ratios: List[float] = []
        low_ratios: List[float] = []
        for idx, (label, url) in enumerate(IMAGES):
            try:
                if "wikimedia.org" in url:
                    await asyncio.sleep(0.8)
                for attempt in range(3):
                    try:
                        orig = await client.fetch(url, max_bytes=turbo.MAX_IMAGE_BYTES)
                        break
                    except turbo.FetchError:
                        if attempt == 2:
                            raise
                        await asyncio.sleep(2)
                orig_wire = https_frame_overhead(len(orig.body) + 250, 1)  # ~250B HTTPS response headers + body
                u_q = urllib.parse.quote(url, safe="")

                st_w, raw_w, body_w, _, _ = await turbo_raw_get(srv_turbo.port, f"/i?u={u_q}&m=balanced", accept="image/webp,*/*")
                st_a, raw_a, body_a, _, _ = await turbo_raw_get(srv_turbo.port, f"/i?u={u_q}&m=balanced", accept="image/avif,image/webp,*/*")
                st_l, raw_l, body_l, _, _ = await turbo_raw_get(srv_turbo.port, f"/i?u={u_q}&m=low", accept="image/webp,*/*")

                if (st_w, st_a, st_l) != (200, 200, 200):
                    raise RuntimeError(f"Turbo returned HTTP {st_w}/{st_a}/{st_l}, not counted")

                w_wire = easypan_wire_bytes(raw_w, stream_deflate=True)
                a_wire = easypan_wire_bytes(raw_a, stream_deflate=True)
                l_wire = easypan_wire_bytes(raw_l, stream_deflate=True)

                rw = orig_wire / max(1, w_wire)
                ra = orig_wire / max(1, a_wire)
                rl = orig_wire / max(1, l_wire)
                webp_ratios.append(rw)
                avif_ratios.append(ra)
                low_ratios.append(rl)

                if save_dir and idx in (2, 3):
                    open(os.path.join(save_dir, f"sample_img_{idx}_orig.jpg"), "wb").write(orig.body)
                    open(os.path.join(save_dir, f"sample_img_{idx}_balanced.webp"), "wb").write(body_w)
                    open(os.path.join(save_dir, f"sample_img_{idx}_low.webp"), "wb").write(body_l)

                print(
                    f"{label:<30} | {orig_wire/1024:>8.1f} | {w_wire/1024:>8.1f} | "
                    f"{a_wire/1024:>8.1f} | {l_wire/1024:>8.1f} | {rw:>5.2f}x | {ra:>5.2f}x"
                )
            except Exception as exc:
                print(f"{label:<30} | ERR: {type(exc).__name__}: {exc}")

        if webp_ratios:
            print(
                f"Images WebP Balanced ({len(webp_ratios)} ok): "
                f"median={statistics.median(webp_ratios):.2f}x, worst={min(webp_ratios):.2f}x, best={max(webp_ratios):.2f}x"
            )
            print(
                f"Images AVIF Balanced ({len(avif_ratios)} ok): "
                f"median={statistics.median(avif_ratios):.2f}x, worst={min(avif_ratios):.2f}x, best={max(avif_ratios):.2f}x"
            )
            print(
                f"Images WebP Low      ({len(low_ratios)} ok): "
                f"median={statistics.median(low_ratios):.2f}x, worst={min(low_ratios):.2f}x, best={max(low_ratios):.2f}x"
            )
        print()

        # ---------------- 3. VIDEOS ----------------
        print("=== 3. FREELY LICENSED VIDEOS (Streaming Fragmented MP4 via Turbo /v) ===")
        print(
            f"{'Video + Profile':<40} | {'Src Res/kbps':>15} | {'Out Res/kbps':>15} | "
            f"{'Src KB':>8} | {'Out KB*':>8} | {'Ratio':>6} | {'TTFB':>6} | {'Speed':>7}"
        )
        print("-" * 124)
        vid_ratios: List[float] = []
        for v_idx, (label, url) in enumerate(VIDEOS):
            try:
                orig = await client.fetch(url, accept_encoding="identity", max_bytes=turbo.MAX_TEMP_VIDEO_BYTES, timeout=40.0)
                src_info = ffprobe_info(orig.body)
                src_wire = https_frame_overhead(len(orig.body) + 250, 1)
                src_desc = f"{src_info.get('width',0)}x{src_info.get('height',0)} {src_info.get('bitrate_kbps',0):.0f}k"
                dur = src_info.get("duration", 0.0)
                u_q = urllib.parse.quote(url, safe="")

                profiles = [("Balanced H.264", "balanced", "h264"), ("Low H.264", "low", "h264")]
                if caps.av1_encoder:
                    profiles.append(("Balanced AV1", "balanced", "av1"))

                for pname, mode, codec in profiles:
                    st, raw_v, body_v, ttfb, total_s = await turbo_raw_get(
                        srv_turbo.port, f"/v?u={u_q}&m={mode}&codec={codec}"
                    )
                    if st != 200 or not body_v:
                        print(f"{label[:24]} [{pname}] | ERR HTTP {st}")
                        continue
                    out_info = ffprobe_info(body_v)
                    out_wire = easypan_wire_bytes(raw_v, stream_deflate=True)
                    ratio = src_wire / max(1, out_wire)
                    vid_ratios.append(ratio)
                    rt_speed = (dur / total_s) if (dur > 0 and total_s > 0) else 0.0
                    out_desc = f"{out_info.get('width',0)}x{out_info.get('height',0)} {out_info.get('bitrate_kbps',0):.0f}k"
                    print(
                        f"{(label[:23] + ' [' + pname + ']'):<40} | {src_desc:>15} | {out_desc:>15} | "
                        f"{src_wire/1024:>8.1f} | {out_wire/1024:>8.1f} | {ratio:>5.2f}x | {ttfb:>5.2f}s | {rt_speed:>5.2f}xRT"
                    )
                    if save_dir and v_idx == 1 and mode == "balanced" and codec == "h264" and caps.ffmpeg:
                        mp4_path = os.path.join(save_dir, "sample_video_balanced.mp4")
                        png_path = os.path.join(save_dir, "sample_video_frame.png")
                        open(mp4_path, "wb").write(body_v)
                        subprocess.run(
                            [caps.ffmpeg, "-y", "-v", "error", "-ss", "3", "-i", mp4_path, "-frames:v", "1", png_path],
                            capture_output=True, timeout=15,
                        )
            except Exception as exc:
                print(f"{label:<40} | ERR: {type(exc).__name__}: {exc}")

        if vid_ratios:
            print(
                f"Videos summary ({len(vid_ratios)} runs): "
                f"median={statistics.median(vid_ratios):.2f}x, worst={min(vid_ratios):.2f}x, best={max(vid_ratios):.2f}x"
            )
    finally:
        await srv_turbo.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--save-samples", default=None, help="Directory to save sample outputs for inspection")
    args = ap.parse_args()
    asyncio.run(run_benchmark(save_dir=args.save_samples))


if __name__ == "__main__":
    main()
