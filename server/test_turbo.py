"""Unit and end-to-end tests for EasyPan Turbo (local fixtures only, no internet required)."""

from __future__ import annotations

import asyncio
import gzip
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
import unittest.mock
import urllib.parse

import easypan_server as srv
import turbo

srv.log = lambda msg: None
turbo._log = lambda msg: None


class FixtureOrigin:
    """Local HTTP/1.1 fixture server paired with an injected public-IP resolver + connector.

    Production SSRF checks remain completely active: the injected resolver returns
    a real public IP (93.184.216.34) for `fixture.test` (and blocked IPs for SSRF
    hostnames), while the injected connector maps `(93.184.216.34, 80)` to this
    local socket only after the real address guard has approved the IP.
    """

    PUBLIC_IP = "93.184.216.34"

    def __init__(self, routes):
        self.routes = routes  # path -> (status, headers_dict, body_bytes) or callable(path)
        self.hits = []
        self._server = None
        self.port = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            line = raw.decode("latin-1").split("\r\n", 1)[0]
            path = line.split(" ")[1]
            self.hits.append(path)
            entry = self.routes.get(path)
            if callable(entry):
                await entry(reader, writer)
                return
            if entry is None:
                body = b"Not Found"
                writer.write(
                    f"HTTP/1.1 404 Not Found\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
                return
            status, headers, body = entry
            hdrs = [f"HTTP/1.1 {status} OK"]
            for k, v in headers.items():
                hdrs.append(f"{k}: {v}")
            if "content-length" not in {k.lower() for k in headers}:
                hdrs.append(f"Content-Length: {len(body)}")
            hdrs.append("Connection: close")
            writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def make_client(self, extra_dns=None) -> turbo.GuardedHttpClient:
        dns_map = {
            "fixture.test": [self.PUBLIC_IP],
            "cdn.fixture.test": [self.PUBLIC_IP],
            "loopback.evil": ["127.0.0.1"],
            "private.evil": ["192.168.1.5"],
            "easypan.evil": ["10.200.0.1"],
            "mixed.evil": [self.PUBLIC_IP, "169.254.169.254"],
            "ipv6loop.evil": ["::1"],
            "v4mapped.evil": ["::ffff:127.0.0.1"],
            "linklocal6.evil": ["fe80::1"],
        }
        if extra_dns:
            dns_map.update(extra_dns)

        async def resolver(host: str, port: int):
            if host in dns_map:
                return dns_map[host]
            raise OSError(f"Unknown test host: {host}")

        async def connector(pinned_ip: str, port: int, ssl_ctx, server_hostname):
            if pinned_ip != self.PUBLIC_IP:
                raise AssertionError(f"Connector received non-fixture IP: {pinned_ip}")
            return await asyncio.open_connection("127.0.0.1", self.port)

        return turbo.GuardedHttpClient(resolver=resolver, connector=connector)


async def raw_http_request(port: int, path: str, *, host: str = "10.200.0.1", accept: str = "*/*"):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Accept: {accept}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1")
    w.write(req)
    await w.drain()
    data = await asyncio.wait_for(r.read(), timeout=10.0)
    w.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, body


class SecurityGuardTest(unittest.TestCase):
    def test_blocked_ip_ranges_v4_and_v6(self):
        blocked = [
            "127.0.0.1", "127.255.255.254", "0.0.0.0", "10.0.0.1",
            "10.200.0.1", "10.200.0.2", "172.16.0.1", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "224.0.0.1", "240.0.0.1",
            "::1", "::", "fc00::1", "fd12::1", "fe80::1", "ff02::1",
            "2002:7f00:1::1", "2002:c0a8:101::1", "64:ff9b::7f00:1",
            "::ffff:127.0.0.1", "::ffff:10.200.0.1", "::ffff:169.254.169.254",
            "not-an-ip",
        ]
        for ip in blocked:
            self.assertTrue(turbo.is_blocked_ip(ip), f"Expected blocked: {ip}")

        allowed = ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"]
        for ip in allowed:
            self.assertFalse(turbo.is_blocked_ip(ip), f"Expected allowed: {ip}")

    def test_validate_url_rejects_bad_schemes_and_literals(self):
        bad = [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "ftp://example.com/a",
            "http://127.0.0.1/",
            "https://10.200.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "https://user:pass@example.com/",
            "https://example.com/a\r\nX-Injected: 1",
        ]
        for u in bad:
            with self.assertRaises(turbo.BlockedUrlError, msg=u):
                turbo.validate_url(u)

    def test_host_header_rebinding_check(self):
        self.assertTrue(turbo.is_allowed_request_host("10.200.0.1", 5555))
        self.assertTrue(turbo.is_allowed_request_host("10.200.0.1:80", 5555))
        self.assertTrue(turbo.is_allowed_request_host("127.0.0.1:5555", 5555))
        self.assertFalse(turbo.is_allowed_request_host("evil.com", 5555))
        self.assertFalse(turbo.is_allowed_request_host("10.200.0.1.evil.com", 5555))
        self.assertFalse(turbo.is_allowed_request_host("", 5555))


class UrlEncodingTest(unittest.TestCase):
    def test_non_ascii_and_spaces_are_encoded_once(self):
        u = turbo.validate_url("https://ar.wikipedia.org/wiki/بلوتوث?q=a b%20c")
        self.assertEqual(
            turbo._request_target(u),
            "/wiki/%D8%A8%D9%84%D9%88%D8%AA%D9%88%D8%AB?q=a%20b%20c",
        )
        self.assertEqual(turbo._ascii_host("bücher.example"), "xn--bcher-kva.example")
        self.assertEqual(turbo._join_redirect("https://a.example/", "/é".encode().decode("latin-1")), "https://a.example/é")

    def test_malformed_ipv6_is_blocked_not_a_crash(self):
        with self.assertRaises(turbo.BlockedUrlError):
            turbo.validate_url("http://[broken/")

    def test_start_offset_rejects_nan_and_inf(self):
        for raw, want in (("nan", 0.0), ("inf", 86400.0), ("-5", 0.0), ("x", 0.0), ("12.5", 12.5)):
            self.assertEqual(turbo._parse_ss({"ss": [raw]}), want)


class HtmlSanitizationTest(unittest.TestCase):
    def test_omitted_head_end_tag_and_bad_link_keep_the_page(self):
        page = turbo.simplify_html(
            "<html><head><title>T</title><meta charset=utf-8><body><p>Kept text</p>"
            '<a href="http://[broken">bad</a>',
            "https://fixture.test/", "balanced",
        )
        self.assertIn("Kept text", page.body_html)
        self.assertEqual(page.title, "T")

    def test_xss_escaping_and_stripping(self):
        malicious = """<!doctype html><html><head>
        <title>Bad <script>alert(0)</script> Title</title>
        <base href="https://cdn.fixture.test/posts/">
        </head><body>
        <script>alert('xss')</script>
        <style>body{display:none}</style>
        <iframe src="https://ads.example/bad"></iframe>
        <div class="ad-banner">Buy now tracker</div>
        <h1>Hello &amp; <b>World</b></h1>
        <a href="javascript:alert(1)">Bad link</a>
        <a href="next.html">Next page</a>
        <img src="data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw=="
             data-src="photo.jpg"
             srcset="small.jpg 480w, mid.jpg 800w, huge.jpg 2400w"
             onerror="alert(2)"
             alt='"><script>alert(3)</script>'>
        <img src="https://fixture.test/pixel.gif" width="1" height="1">
        </body></html>"""

        page = turbo.simplify_html(malicious, "https://fixture.test/orig", "balanced")
        rendered = turbo._render_page_html(page, "https://fixture.test/orig", "balanced", turbo.ToolCapabilities()).decode()
        self.assertNotIn("<script", rendered.lower())
        self.assertNotIn("onerror=", rendered.lower())
        self.assertNotIn("javascript:", rendered.lower())
        self.assertNotIn("<iframe", rendered.lower())
        self.assertNotIn("Buy now tracker", rendered)
        self.assertNotIn("pixel.gif", rendered)
        # Base href resolved + srcset picked 800w for balanced (720px target)
        self.assertIn(urllib.parse.quote("https://cdn.fixture.test/posts/mid.jpg", safe=""), rendered)
        self.assertIn(urllib.parse.quote("https://cdn.fixture.test/posts/next.html", safe=""), rendered)
        self.assertIn("Open original", rendered)

        # Low mode picks 480w candidate
        page_low = turbo.simplify_html(malicious, "https://fixture.test/orig", "low")
        self.assertIn("https://cdn.fixture.test/posts/small.jpg", page_low.image_urls)

    def test_svg_sanitization(self):
        dirty = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>evil()</script><foreignObject><div>x</div></foreignObject><circle r="10"/></svg>'
        clean = turbo.sanitize_svg(dirty).decode()
        self.assertNotIn("<script", clean.lower())
        self.assertNotIn("onload=", clean.lower())
        self.assertNotIn("foreignobject", clean.lower())
        self.assertIn("<circle", clean.lower())


@unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg not available")
class FfmpegInputTest(unittest.IsolatedAsyncioTestCase):
    """Untrusted bytes must never make ffmpeg open other files."""

    def setUp(self):
        self.ff = shutil.which("ffmpeg")
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.secret = os.path.join(self.td.name, "secret.png")
        subprocess.run(
            [self.ff, "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=320x240:d=1", "-frames:v", "1", self.secret],
            check=True, timeout=15,
        )
        self.secret_ts = os.path.join(self.td.name, "secret.ts")
        subprocess.run(
            [self.ff, "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=320x240:d=1", "-c:v", "libx264", self.secret_ts],
            check=True, timeout=15,
        )

    def test_playlist_disguised_as_video_cannot_read_local_files(self):
        caps = turbo.ToolCapabilities(ffmpeg=self.ff, h264_encoder="libx264", aac_encoder="aac")
        for name, text in (
            ("concat", "ffconcat version 1.0\nfile secret.ts\n"),
            ("hls", "#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\nsecret.ts\n#EXT-X-ENDLIST\n"),
        ):
            path = os.path.join(self.td.name, "input.bin")
            with open(path, "w") as fh:
                fh.write(text)
            argv = turbo._ffmpeg_video_args(
                caps, mode="low", codec="h264", audio_only=False, ss=0,
                input_spec=path, protocol_whitelist="file,pipe",
            )
            out = subprocess.run(argv, capture_output=True, timeout=20)
            self.assertEqual(out.stdout, b"", name)
            # Control: the same input does leak without the format whitelist.
            i = argv.index("-format_whitelist")
            if name == "concat":
                leak = subprocess.run(argv[:i] + argv[i + 2:], capture_output=True, timeout=20)
                self.assertGreater(len(leak.stdout), 0)

    async def test_transparent_png_keeps_alpha(self):
        png = subprocess.run(
            [self.ff, "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=900x600:d=1,format=rgba,colorchannelmixer=aa=0.3",
             "-frames:v", "1", "-f", "image2pipe", "-c:v", "png", "pipe:1"],
            capture_output=True, timeout=15,
        ).stdout
        caps = turbo.ToolCapabilities(ffmpeg=self.ff, webp_encoder="libwebp", avif_encoder="libaom-av1")
        ct, _, _ = await turbo.transcode_image(png, "image/png", "balanced", "image/avif,image/webp", caps)
        self.assertEqual(ct, "image/webp")


class TurboServerTest(unittest.IsolatedAsyncioTestCase):
    ff: str | None = None
    png_bytes: bytes = b""
    mkv_bytes: bytes = b""

    @classmethod
    def setUpClass(cls):
        cls.ff = shutil.which("ffmpeg")
        if cls.ff:
            p_png = subprocess.run(
                [cls.ff, "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=1000x700:d=0.1",
                 "-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "pipe:1"],
                capture_output=True, timeout=15,
            )
            cls.png_bytes = p_png.stdout
            p_mkv = subprocess.run(
                [cls.ff, "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=640x480:r=24:d=8",
                 "-f", "lavfi", "-i", "sine=frequency=440:duration=8",
                 "-c:v", "libx264", "-preset", "ultrafast", "-c:a", "aac",
                 "-f", "matroska", "pipe:1"],
                capture_output=True, timeout=20,
            )
            cls.mkv_bytes = p_mkv.stdout

    async def asyncSetUp(self):
        html_page = (
            "<html><head><meta charset='iso-8859-1'><title>Caf\xe9</title></head>"
            "<body><h1>Caf\xe9 Menu</h1><p>Readable content here.</p>"
            "<a href='/page2'>Two</a><img data-src='/pic.png'></body></html>"
        ).encode("iso-8859-1")
        gz_page = gzip.compress(html_page)

        async def slow_video_origin(_r, writer):
            # Stream chunks slowly so client disconnect happens while ffmpeg is still active.
            hdr = (
                f"HTTP/1.1 200 OK\r\nContent-Type: video/x-matroska\r\n"
                f"Content-Length: {len(self.mkv_bytes)}\r\nConnection: close\r\n\r\n"
            ).encode()
            writer.write(hdr)
            await writer.drain()
            for off in range(0, len(self.mkv_bytes), 32768):
                writer.write(self.mkv_bytes[off : off + 32768])
                await writer.drain()
                await asyncio.sleep(0.05)

        routes = {
            "/article": (200, {"Content-Type": "text/html", "Content-Encoding": "gzip"}, gz_page),
            "/ratelimit": (429, {"Content-Type": "text/html"}, b"<html><body>Too Many Requests</body></html>"),
            "/pic.png": (200, {"Content-Type": "image/png"}, self.png_bytes or b"\x89PNG\r\n\x1a\n" + b"\x00" * 64),
            "/tiny.png": (200, {"Content-Type": "image/png"}, b"\x89PNG\r\n\x1a\n" + b"\x00" * 30),
            "/evil.svg": (200, {"Content-Type": "image/svg+xml"}, b'<svg onload="alert(1)"><script>x()</script><rect width="10" height="10"/></svg>'),
            "/redir-loopback": (302, {"Location": "http://127.0.0.1/secret"}, b""),
            "/redir-easypan": (302, {"Location": "http://10.200.0.1/"}, b""),
            "/redir-dns-priv": (302, {"Location": "http://private.evil/admin"}, b""),
            "/redir-file": (302, {"Location": "file:///etc/passwd"}, b""),
            "/hls-ssrf.m3u8": (
                200, {"Content-Type": "application/vnd.apple.mpegurl"},
                b"#EXTM3U\n#EXTINF:4.0,\nhttp://127.0.0.1/secret.ts\n#EXT-X-ENDLIST\n",
            ),
            "/hls-drm.m3u8": (
                200, {"Content-Type": "application/vnd.apple.mpegurl"},
                b'#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="https://fixture.test/k"\n#EXTINF:4.0,\nseg.ts\n',
            ),
            "/dash-drm.mpd": (
                200, {"Content-Type": "application/dash+xml"},
                b'<MPD><Period><AdaptationSet><ContentProtection schemeIdUri="urn:uuid:edef8ba9"/></AdaptationSet></Period></MPD>',
            ),
            "/video.mkv": slow_video_origin,
        }
        self.origin = FixtureOrigin(routes)
        await self.origin.start()

        caps = turbo.ToolCapabilities(
            ffmpeg=self.ff,
            webp_encoder="libwebp" if self.ff else None,
            h264_encoder="libx264" if self.ff else None,
            aac_encoder="aac" if self.ff else None,
        )
        self.turbo_srv = turbo.TurboServer(client=self.origin.make_client(), capabilities=caps)
        await self.turbo_srv.start()

    async def asyncTearDown(self):
        await self.turbo_srv.close()
        await self.origin.close()

    async def test_home_headers_and_host_rebinding_rejected(self):
        status, hdrs, body = await raw_http_request(self.turbo_srv.port, "/")
        self.assertEqual(status, 200)
        self.assertIn(b"EasyPan Turbo", body)
        self.assertIn("default-src 'none'", hdrs.get("content-security-policy", ""))
        self.assertNotIn("script-src", hdrs.get("content-security-policy", ""))
        self.assertNotIn("access-control-allow-origin", hdrs)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

        bad_status, _, _ = await raw_http_request(self.turbo_srv.port, "/", host="attacker.example")
        self.assertEqual(bad_status, 403)

    async def test_page_gzip_charset_and_rewriting(self):
        u = urllib.parse.quote("http://fixture.test/article", safe="")
        status, hdrs, body = await raw_http_request(self.turbo_srv.port, f"/p?u={u}&m=balanced")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("Café Menu", text)
        self.assertIn("/i?u=", text)
        self.assertIn("Open original", text)
        self.assertIn("default-src 'none'", hdrs.get("content-security-policy", ""))

        u429 = urllib.parse.quote("http://fixture.test/ratelimit", safe="")
        st429, _, body429 = await raw_http_request(self.turbo_srv.port, f"/p?u={u429}&m=balanced")
        self.assertEqual(st429, 429)
        self.assertIn(b"Open original", body429)

    async def test_ssrf_direct_and_redirects_blocked(self):
        targets = [
            "http://loopback.evil/",
            "http://private.evil/",
            "http://easypan.evil/",
            "http://mixed.evil/",
            "http://ipv6loop.evil/",
            "http://v4mapped.evil/",
            "http://linklocal6.evil/",
            "http://fixture.test/redir-loopback",
            "http://fixture.test/redir-easypan",
            "http://fixture.test/redir-dns-priv",
            "http://fixture.test/redir-file",
        ]
        for t in targets:
            u = urllib.parse.quote(t, safe="")
            status, _, _ = await raw_http_request(self.turbo_srv.port, f"/p?u={u}")
            self.assertEqual(status, 403, f"Expected 403 for {t}, got {status}")

    async def test_svg_sanitized_and_sandboxed(self):
        u = urllib.parse.quote("http://fixture.test/evil.svg", safe="")
        status, hdrs, body = await raw_http_request(self.turbo_srv.port, f"/i?u={u}", accept="image/webp,*/*")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("content-type"), "image/svg+xml")
        self.assertIn("sandbox", hdrs.get("content-security-policy", ""))
        self.assertNotIn(b"<script", body.lower())
        self.assertNotIn(b"onload=", body.lower())

    async def test_image_transcode_smaller_and_lru_cache(self):
        if not self.ff or not self.png_bytes:
            self.skipTest("ffmpeg not available")
        u = urllib.parse.quote("http://fixture.test/pic.png", safe="")
        s1, h1, b1 = await raw_http_request(self.turbo_srv.port, f"/i?u={u}&m=balanced", accept="image/webp,*/*")
        self.assertEqual(s1, 200)
        self.assertEqual(h1.get("content-type"), "image/webp")
        self.assertLess(len(b1), len(self.png_bytes) // 3)

        # Second request must be served from LRU cache without hitting origin again.
        hits_before = self.origin.hits.count("/pic.png")
        s2, _, b2 = await raw_http_request(self.turbo_srv.port, f"/i?u={u}&m=balanced", accept="image/webp,*/*")
        self.assertEqual(s2, 200)
        self.assertEqual(b2, b1)
        self.assertEqual(self.origin.hits.count("/pic.png"), hits_before)

        # Tiny image must not expand.
        ut = urllib.parse.quote("http://fixture.test/tiny.png", safe="")
        st, _, bt = await raw_http_request(self.turbo_srv.port, f"/i?u={ut}&m=balanced", accept="image/webp,*/*")
        self.assertEqual(st, 200)
        self.assertEqual(len(bt), 38)

    async def test_rate_limited_image_is_retried_once(self):
        calls = []

        async def limited(_r, w):
            calls.append(1)
            if len(calls) == 1:
                w.write(b"HTTP/1.1 429 X\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n")
            else:
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 4\r\n\r\n\x89PNG")
            await w.drain()

        self.origin.routes["/lim.png"] = limited
        u = urllib.parse.quote("http://fixture.test/lim.png", safe="")
        status, _, body = await raw_http_request(self.turbo_srv.port, f"/i?u={u}")
        self.assertEqual((status, body, len(calls)), (200, b"\x89PNG", 2))

    async def test_drm_hls_and_dash_refused(self):
        if not self.ff:
            self.skipTest("ffmpeg not available")
        for path in ("/hls-drm.m3u8", "/dash-drm.mpd"):
            u = urllib.parse.quote(f"http://fixture.test{path}", safe="")
            status, _, _ = await raw_http_request(self.turbo_srv.port, f"/v?u={u}")
            self.assertEqual(status, 403, f"Expected 403 DRM refusal for {path}")

    async def test_close_does_not_hang_on_open_connections(self):
        _r, w = await asyncio.open_connection("127.0.0.1", self.turbo_srv.port)
        await asyncio.sleep(0.05)
        t0 = time.monotonic()
        await self.turbo_srv.close()
        self.assertLess(time.monotonic() - t0, 1.5)
        w.close()

    async def test_page_scripts_cannot_reach_loopback(self):
        browser, _ = turbo._find_browser()
        if not browser:
            self.skipTest("no Edge/Chrome")
        hits = []

        async def local_service(r, w):
            hits.append(await r.read(200))
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await w.drain()
            w.close()

        local = await asyncio.start_server(local_service, "127.0.0.1", 0)
        port = local.sockets[0].getsockname()[1]
        page = (
            "<html><body><p id=o>before</p><script>"
            f"fetch('http://127.0.0.1:{port}/x',{{mode:'no-cors'}}).catch(()=>0)"
            f";new Image().src='http://localhost:{port}/y'"
            ";document.getElementById('o').textContent='script ran'</script></body></html>"
        ).encode()
        self.origin.routes["/js"] = (200, {"Content-Type": "text/html"}, page)
        # The browser proxy dials the pinned public address itself; send that one to the fixture.
        real_open = asyncio.open_connection

        async def fake_open(host, p, **kw):
            if host == FixtureOrigin.PUBLIC_IP:
                host, p = "127.0.0.1", self.origin.port
            return await real_open(host, p, **kw)

        with unittest.mock.patch.object(turbo.asyncio, "open_connection", fake_open):
            dom = await turbo.render_dom_with_browser(browser, "http://fixture.test/js", self.origin.make_client(), 25)
        local.close()
        self.assertIn("script ran", dom)
        self.assertEqual(hits, [])

    async def test_hls_ssrf_subresource_blocked(self):
        if not self.ff:
            self.skipTest("ffmpeg not available")
        u = urllib.parse.quote("http://fixture.test/hls-ssrf.m3u8", safe="")
        status, _, body = await raw_http_request(self.turbo_srv.port, f"/v?u={u}")
        # Segment points to 127.0.0.1 and is blocked before ffmpeg gets any media.
        self.assertNotEqual(status, 200)
        self.assertNotIn("/secret.ts", self.origin.hits)

    async def test_video_disconnect_kills_ffmpeg(self):
        if not self.ff or not self.mkv_bytes:
            self.skipTest("ffmpeg not available")
        u = urllib.parse.quote("http://fixture.test/video.mkv", safe="")
        r, w = await asyncio.open_connection("127.0.0.1", self.turbo_srv.port)
        w.write(
            f"GET /v?u={u}&m=low&codec=h264 HTTP/1.1\r\nHost: 10.200.0.1\r\nConnection: close\r\n\r\n".encode()
        )
        await w.drain()
        first = await asyncio.wait_for(r.read(4096), timeout=10.0)
        self.assertIn(b"200 OK", first)
        self.assertIn(b"video/mp4", first)
        # Disconnect abruptly mid-stream; ffmpeg must be killed promptly.
        w.close()
        for _ in range(30):
            if not self.turbo_srv.active_ffmpeg_procs:
                break
            await asyncio.sleep(0.1)
        self.assertEqual(len(self.turbo_srv.active_ffmpeg_procs), 0)


class TurboEndToEndProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cleanup = []
        self.origin = FixtureOrigin({
            "/hello": (200, {"Content-Type": "text/html"}, b"<html><title>Hi</title><body><h1>From Turbo</h1></body></html>"),
        })
        await self.origin.start()
        self.cleanup.append(self.origin.close)

        self.turbo_srv = turbo.TurboServer(
            client=self.origin.make_client(),
            capabilities=turbo.ToolCapabilities(),
        )
        await self.turbo_srv.start()
        self.cleanup.append(self.turbo_srv.close)

    async def asyncTearDown(self):
        for fn in reversed(self.cleanup):
            res = fn()
            if asyncio.iscoroutine(res):
                await res
        await asyncio.sleep(0.05)

    async def _start_session(self, turbo_port):
        ours, theirs = socket.socketpair()
        for s in (ours, theirs):
            s.setblocking(False)
        session = srv.EasyPanSession(theirs, None, srv.RacingDnsResolver(), turbo_port=turbo_port)
        task = asyncio.create_task(session.run())
        self.cleanup += [ours.close, task.cancel]
        reader = srv.FrameReader(ours)
        return ours, reader, session

    async def _send(self, sock, ftype, stream=0, payload=b"", flags=0):
        frame = srv.FRAME_HDR.pack(ftype, flags, stream, len(payload)) + payload
        await asyncio.get_running_loop().sock_sendall(sock, frame)

    async def test_e2e_turbo_http_and_443_reset_over_frame_protocol(self):
        sock, reader, _session = await self._start_session(self.turbo_srv.port)
        await self._send(sock, srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        ftype, _, _ = await asyncio.wait_for(reader.next(), 2)
        self.assertEqual(ftype, srv.TYPE_HELLO)

        # 10.200.0.1:443 must RESET immediately so HTTPS-first browsers fall back.
        await self._send(sock, srv.TYPE_TCP_OPEN, 1, socket.inet_aton("10.200.0.1") + struct.pack("!H", 443))
        ftype, sid, _ = await asyncio.wait_for(reader.next(), 2)
        self.assertEqual((ftype, sid), (srv.TYPE_TCP_RESET, 1))

        # 10.200.0.1:80 routes to Turbo through real EasyPan frames + streaming deflate.
        await self._send(sock, srv.TYPE_TCP_OPEN, 2, socket.inet_aton("10.200.0.1") + struct.pack("!H", 80))
        u = urllib.parse.quote("http://fixture.test/hello", safe="")
        req = f"GET /p?u={u} HTTP/1.1\r\nHost: 10.200.0.1\r\nConnection: close\r\n\r\n".encode()
        await self._send(sock, srv.TYPE_TCP_DATA, 2, req)

        got = bytearray()
        while True:
            ftype, sid, payload = await asyncio.wait_for(reader.next(), 5)
            if sid != 2:
                continue
            if ftype == srv.TYPE_TCP_DATA:
                got += payload
            elif ftype == srv.TYPE_TCP_CLOSE:
                break
        self.assertIn(b"200 OK", got)
        self.assertIn(b"From Turbo", got)

    async def test_turbo_unavailable_leaves_normal_tunnel_working(self):
        sock, reader, _session = await self._start_session(turbo_port=None)

        # Turbo port 80 resets cleanly when Turbo failed to start.
        await self._send(sock, srv.TYPE_TCP_OPEN, 1, socket.inet_aton("10.200.0.1") + struct.pack("!H", 80))
        ftype, sid, _ = await asyncio.wait_for(reader.next(), 2)
        self.assertEqual((ftype, sid), (srv.TYPE_TCP_RESET, 1))

        # Normal tunnel traffic still works untouched.
        body = b"normal tunnel bytes " * 200
        async def serve(_r, w):
            w.write(body)
            await w.drain()
            w.close()
        origin = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.cleanup.append(origin.close)
        port = origin.sockets[0].getsockname()[1]

        await self._send(sock, srv.TYPE_TCP_OPEN, 2, socket.inet_aton("127.0.0.1") + struct.pack("!H", port))
        got = bytearray()
        while True:
            ftype, sid, payload = await asyncio.wait_for(reader.next(), 5)
            if sid != 2:
                continue
            if ftype == srv.TYPE_TCP_DATA:
                got += payload
            elif ftype == srv.TYPE_TCP_CLOSE:
                break
        self.assertEqual(bytes(got), body)


if __name__ == "__main__":
    unittest.main()
