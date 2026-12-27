#!/usr/bin/env python3
"""EasyPan Turbo — opt-in PC-side compression & transcoding proxy for http://10.200.0.1/.

Stdlib-only asyncio HTTP/1.1 server bound to 127.0.0.1:<ephemeral>. EasyPanSession
routes TCP_OPEN(10.200.0.1:80) here and immediately resets other ports (like 443).
Normal tunnel traffic never touches this module and stays byte-exact.

External tools are optional and probed via real self-tests at startup:
  - ffmpeg: WebP/AVIF image transcoding + fragmented-MP4 H.264/AV1 video streaming
  - Edge/Chrome: optional headless --dump-dom fallback for JS-only pages (throwaway
    temp profile, sandbox ON, routed through a guarded SSRF-blocking proxy)
  - yt-dlp: optional URL resolution for supported video sites if present on PATH
"""

from __future__ import annotations

import asyncio
import collections
import dataclasses
import html
import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from html.parser import HTMLParser
from typing import AsyncIterator, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

TURBO_VIRTUAL_IP = "10.200.0.1"
TURBO_HTTP_PORT = 80

_EASYPAN_NET = ipaddress.ip_network("10.200.0.0/24")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

MAX_REDIRECTS = 6
MAX_PAGE_BYTES = 5 * 1024 * 1024      # 5 MB HTML cap
MAX_IMAGE_BYTES = 15 * 1024 * 1024    # 15 MB image fetch cap
MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MB HLS/DASH manifest cap
MAX_TEMP_VIDEO_BYTES = 64 * 1024 * 1024  # 64 MB fallback cap for non-faststart MP4
FETCH_TIMEOUT = 15.0
MEDIA_TIMEOUT = 25.0
BROWSER_TIMEOUT = 25.0
IMAGE_CACHE_MAX_ITEMS = 256
IMAGE_CACHE_MAX_BYTES = 32 * 1024 * 1024
IMAGE_CONCURRENCY = 4
MAX_RETRY_AFTER = 12                  # seconds to wait once for a rate-limited image
VIDEO_CONCURRENCY = 2
BROWSER_CONCURRENCY = 1

# ffmpeg picks a demuxer by sniffing content, so a "video" or "image" could really be
# an HLS/concat playlist naming local files. Only self-contained formats are allowed;
# playlists are parsed here and fetched through GuardedHttpClient instead.
FFMPEG_IMAGE_FORMATS = "jpeg_pipe,png_pipe,webp_pipe,webp_anim,gif,gif_pipe,bmp_pipe,tiff_pipe,mov"
FFMPEG_MEDIA_FORMATS = "mov,matroska,webm,mpegts,flv,avi,mp3,aac,ogg,wav,flac"
FFMPEG_MAX_PIXELS = "60000000"

# Says "mobile" for layout but does not pose as Chrome: Wikimedia answers 429 to fake browsers.
USER_AGENT = "Mozilla/5.0 (Linux; Android 14; Mobile) TurboProxy/1.0"

HTML_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "media-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE)
_META_CHARSET_RE = re.compile(
    rb"<meta[^>]+charset\s*=\s*['\"]?\s*([a-zA-Z0-9._-]+)", re.IGNORECASE
)
_AD_CLASS_RE = re.compile(
    r"(?:^|[\s_-])(ad-slot|ad-banner|ad-container|ad-wrapper|advert|advertisement|"
    r"adsense|cookie-banner|cookie-consent|consent-banner|gdpr-banner|onetrust|"
    r"newsletter-popup|subscribe-modal|promo-banner|taboola|outbrain)(?:$|[\s_-])",
    re.IGNORECASE,
)


def _log(msg: str) -> None:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [Turbo] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Security: URL validation, SSRF IP guard, DNS pinning, Host header check
# ---------------------------------------------------------------------------

class BlockedUrlError(ValueError):
    """Raised when a URL fails scheme, syntax, or SSRF address checks."""


class FetchError(Exception):
    """Raised when an upstream HTTP/HTTPS fetch fails."""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


def is_blocked_ip(ip_str: str) -> bool:
    """Block loopback, private, link-local, multicast, reserved, CGNAT, and 10.200.0.0/24."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if is_blocked_ip(str(ip.ipv4_mapped)):
            return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _EASYPAN_NET or ip in _CGNAT_NET:
            return True
    elif ip.sixtofour is not None and is_blocked_ip(str(ip.sixtofour)):
        return True
    return not ip.is_global


def validate_url(url: str) -> urllib.parse.SplitResult:
    """Validate an outbound target URL: http/https only, clean host & port, no control chars."""
    if not url or len(url) > 4096 or _CONTROL_CHAR_RE.search(url):
        raise BlockedUrlError("Invalid or malformed URL")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise BlockedUrlError("Invalid or malformed URL") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise BlockedUrlError(f"Blocked scheme: {scheme or 'missing'}")
    if parsed.username is not None or parsed.password is not None:
        raise BlockedUrlError("URLs with embedded credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise BlockedUrlError("Missing host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedUrlError("Invalid port") from exc
    if port is not None and (port <= 0 or port > 65535):
        raise BlockedUrlError("Invalid port")
    # Reject raw blocked IP literals early before DNS.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if is_blocked_ip(host):
            raise BlockedUrlError("Target IP address is blocked")
    return parsed


def _request_target(parsed: urllib.parse.SplitResult) -> str:
    """ASCII request target: percent-encode spaces and non-ASCII, keep existing escapes."""
    target = urllib.parse.quote(parsed.path or "/", safe="/%:@!$&'()*+,;=~-._")
    if parsed.query:
        target += "?" + urllib.parse.quote(parsed.query, safe="/%:@!$&'()*+,;=~-._?")
    return target


def _ascii_host(host: str) -> str:
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise BlockedUrlError("Invalid host name") from exc


def _join_redirect(current: str, location: str) -> str:
    # Headers were decoded as latin-1; servers that send raw UTF-8 here need it back.
    try:
        location = location.encode("latin-1").decode("utf-8")
    except UnicodeError:
        pass
    try:
        return urllib.parse.urljoin(current, location)
    except ValueError as exc:
        raise BlockedUrlError("Invalid redirect") from exc


def is_allowed_request_host(host_header: str, bound_port: int) -> bool:
    """Validate incoming HTTP Host header against DNS rebinding."""
    if not host_header or _CONTROL_CHAR_RE.search(host_header):
        return False
    h = host_header.strip().lower()
    allowed = {
        TURBO_VIRTUAL_IP,
        f"{TURBO_VIRTUAL_IP}:80",
        "127.0.0.1",
        f"127.0.0.1:{bound_port}",
        "localhost",
        f"localhost:{bound_port}",
        "[::1]",
        f"[::1]:{bound_port}",
    }
    return h in allowed


ResolverFn = Callable[[str, int], Awaitable[List[str]]]
ConnectorFn = Callable[[str, int, Optional[ssl.SSLContext], Optional[str]], Awaitable[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


async def default_resolve_host(host: str, port: int) -> List[str]:
    loop = asyncio.get_running_loop()
    for delay in (0.3, 1.0, None):  # one dropped DNS reply should not fail a whole page
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            break
        except socket.gaierror:
            if delay is None:
                raise
            await asyncio.sleep(delay)
    ips: List[str] = []
    seen = set()
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips


async def default_connect(
    pinned_ip: str,
    port: int,
    ssl_ctx: Optional[ssl.SSLContext],
    server_hostname: Optional[str],
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if ssl_ctx is not None:
        return await asyncio.open_connection(
            pinned_ip, port, ssl=ssl_ctx, server_hostname=server_hostname
        )
    return await asyncio.open_connection(pinned_ip, port)


@dataclasses.dataclass
class FetchResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    wire_bytes: int = 0


class GuardedStream:
    """Streaming HTTP/1.1 response pinned to a validated public IP."""

    def __init__(
        self,
        url: str,
        status: int,
        headers: Dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        initial_buf: bytes,
        chunked: bool,
        content_length: Optional[int],
        content_encoding: str,
        timeout: float,
    ) -> None:
        self.url = url
        self.status = status
        self.headers = headers
        self._reader = reader
        self._writer = writer
        self._buf = bytearray(initial_buf)
        self._chunked = chunked
        self._content_length = content_length
        self._content_encoding = content_encoding
        self._timeout = timeout
        self.wire_bytes = 0
        self._closed = False

    async def _read_more(self) -> bytes:
        data = await asyncio.wait_for(self._reader.read(32768), timeout=self._timeout)
        return data

    async def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            more = await self._read_more()
            if not more:
                break
            self._buf += more
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def _read_line(self) -> bytes:
        while True:
            idx = self._buf.find(b"\n")
            if idx != -1:
                line = bytes(self._buf[: idx + 1])
                del self._buf[: idx + 1]
                return line
            if len(self._buf) > 65536:
                raise FetchError("Chunk header line too long")
            more = await self._read_more()
            if not more:
                line = bytes(self._buf)
                self._buf.clear()
                return line
            self._buf += more

    async def _iter_raw_wire(self) -> AsyncIterator[bytes]:
        if self._chunked:
            while True:
                line = await self._read_line()
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                if not size_str:
                    continue
                try:
                    chunk_size = int(size_str, 16)
                except ValueError as exc:
                    raise FetchError("Malformed chunked encoding") from exc
                if chunk_size == 0:
                    break
                remaining = chunk_size
                while remaining > 0:
                    take = min(remaining, 32768)
                    part = await self._read_exact(take)
                    if not part:
                        raise FetchError("Unexpected EOF in chunked response")
                    remaining -= len(part)
                    self.wire_bytes += len(part)
                    yield part
                # Trailing CRLF after chunk data
                await self._read_line()
        elif self._content_length is not None:
            remaining = self._content_length
            while remaining > 0:
                if self._buf:
                    take = min(remaining, len(self._buf))
                    part = bytes(self._buf[:take])
                    del self._buf[:take]
                else:
                    more = await self._read_more()
                    if not more:
                        break
                    take = min(remaining, len(more))
                    part = more[:take]
                    if take < len(more):
                        self._buf += more[take:]
                remaining -= len(part)
                self.wire_bytes += len(part)
                yield part
        else:
            if self._buf:
                part = bytes(self._buf)
                self._buf.clear()
                self.wire_bytes += len(part)
                yield part
            while True:
                more = await self._read_more()
                if not more:
                    break
                self.wire_bytes += len(more)
                yield more

    async def iter_chunks(self, *, decode_compression: bool = True, max_bytes: Optional[int] = None) -> AsyncIterator[bytes]:
        decompressor = None
        if decode_compression:
            if self._content_encoding == "gzip":
                decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif self._content_encoding == "deflate":
                decompressor = zlib.decompressobj(zlib.MAX_WBITS)
        total = 0
        try:
            async for raw in self._iter_raw_wire():
                if decompressor is not None:
                    try:
                        out = decompressor.decompress(raw)
                    except zlib.error:
                        # Some servers send raw deflate for Content-Encoding: deflate.
                        if self._content_encoding == "deflate" and total == 0:
                            decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                            out = decompressor.decompress(raw)
                        else:
                            raise FetchError("Corrupt upstream compressed response")
                else:
                    out = raw
                if out:
                    total += len(out)
                    if max_bytes is not None and total > max_bytes:
                        raise FetchError("Upstream response exceeded size limit", status=413)
                    yield out
            if decompressor is not None:
                tail = decompressor.flush()
                if tail:
                    total += len(tail)
                    if max_bytes is not None and total > max_bytes:
                        raise FetchError("Upstream response exceeded size limit", status=413)
                    yield tail
        finally:
            self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._writer.close()
            except Exception:
                pass


class GuardedHttpClient:
    """Async HTTP/1.1 client enforcing verified HTTPS, DNS pinning, SSRF blocking, and no cookies."""

    def __init__(
        self,
        *,
        resolver: Optional[ResolverFn] = None,
        connector: Optional[ConnectorFn] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self._resolver = resolver or default_resolve_host
        self._connector = connector or default_connect
        self._ssl_ctx = ssl_context or ssl.create_default_context()

    async def resolve_and_pin(self, host: str, port: int) -> str:
        try:
            ips = await self._resolver(host, port)
        except OSError as exc:
            raise FetchError(f"DNS lookup failed: {exc}") from exc
        if not ips:
            raise FetchError("DNS lookup returned no addresses")
        for ip in ips:
            if is_blocked_ip(ip):
                raise BlockedUrlError("Target resolves to a blocked IP address")
        return ips[0]

    async def open_stream(
        self,
        url: str,
        *,
        accept: str = "*/*",
        accept_encoding: str = "gzip, deflate",
        timeout: float = FETCH_TIMEOUT,
    ) -> GuardedStream:
        current = url
        for _hop in range(MAX_REDIRECTS + 1):
            parsed = validate_url(current)
            scheme = parsed.scheme.lower()
            host = _ascii_host(parsed.hostname or "")
            port = parsed.port or (443 if scheme == "https" else 80)
            pinned_ip = await self.resolve_and_pin(host, port)

            path = _request_target(parsed)
            default_port = 443 if scheme == "https" else 80
            host_hdr = host if port == default_port else f"{host}:{port}"
            if ":" in host and not host.startswith("["):
                host_hdr = f"[{host}]" if port == default_port else f"[{host}]:{port}"

            ssl_ctx = self._ssl_ctx if scheme == "https" else None
            try:
                reader, writer = await asyncio.wait_for(
                    self._connector(pinned_ip, port, ssl_ctx, host if ssl_ctx else None),
                    timeout=timeout,
                )
            except Exception as exc:
                raise FetchError(f"Connection failed: {exc}") from exc

            try:
                req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host_hdr}\r\n"
                    f"User-Agent: {USER_AGENT}\r\n"
                    f"Accept: {accept}\r\n"
                    f"Accept-Language: en-US,en;q=0.9\r\n"
                    f"Accept-Encoding: {accept_encoding}\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                ).encode("latin-1")
                writer.write(req)
                await asyncio.wait_for(writer.drain(), timeout=timeout)

                header_buf = bytearray()
                while b"\r\n\r\n" not in header_buf:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
                    if not chunk:
                        raise FetchError("Upstream closed before sending headers")
                    header_buf += chunk
                    if len(header_buf) > 65536:
                        raise FetchError("Upstream response headers too large")

                sep = header_buf.index(b"\r\n\r\n")
                raw_hdrs = bytes(header_buf[:sep]).decode("latin-1", errors="replace")
                initial_body = bytes(header_buf[sep + 4 :])
                lines = raw_hdrs.split("\r\n")
                status_parts = lines[0].split(" ", 2)
                if len(status_parts) < 2 or not status_parts[1].isdigit():
                    raise FetchError("Invalid HTTP status line")
                status = int(status_parts[1])
                headers: Dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        k_low = k.strip().lower()
                        if k_low != "set-cookie":  # Never store or forward cookies
                            headers[k_low] = v.strip()

                if status in (301, 302, 303, 307, 308) and "location" in headers:
                    writer.close()
                    current = _join_redirect(current, headers["location"])
                    continue

                te = headers.get("transfer-encoding", "").lower()
                chunked = "chunked" in te
                cl: Optional[int] = None
                if not chunked and "content-length" in headers:
                    try:
                        cl = int(headers["content-length"])
                    except ValueError:
                        cl = None
                ce = headers.get("content-encoding", "").lower().strip()
                return GuardedStream(
                    url=current,
                    status=status,
                    headers=headers,
                    reader=reader,
                    writer=writer,
                    initial_buf=initial_body,
                    chunked=chunked,
                    content_length=cl,
                    content_encoding=ce,
                    timeout=timeout,
                )
            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass
                raise

        raise FetchError("Too many redirects")

    async def fetch(
        self,
        url: str,
        *,
        accept: str = "*/*",
        accept_encoding: str = "gzip, deflate",
        max_bytes: int = MAX_PAGE_BYTES,
        timeout: float = FETCH_TIMEOUT,
        decode_compression: bool = True,
    ) -> FetchResponse:
        stream = await self.open_stream(
            url, accept=accept, accept_encoding=accept_encoding, timeout=timeout
        )
        buf = bytearray()
        try:
            async for chunk in stream.iter_chunks(
                decode_compression=decode_compression, max_bytes=max_bytes
            ):
                buf += chunk
        finally:
            stream.close()
        return FetchResponse(
            url=stream.url,
            status=stream.status,
            headers=stream.headers,
            body=bytes(buf),
            wire_bytes=stream.wire_bytes,
        )


# ---------------------------------------------------------------------------
# Tool discovery & startup encoder self-verification
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ToolCapabilities:
    ffmpeg: Optional[str] = None
    webp_encoder: Optional[str] = None
    avif_encoder: Optional[str] = None
    h264_encoder: Optional[str] = None
    av1_encoder: Optional[str] = None
    aac_encoder: Optional[str] = None
    browser: Optional[str] = None
    browser_name: str = "unavailable"
    ytdlp: Optional[str] = None

    def summary_rows(self) -> List[Tuple[str, str]]:
        return [
            ("ffmpeg", "ready" if self.ffmpeg else "not found"),
            ("Images", ", ".join(x for x in (self.avif_encoder and "AVIF", self.webp_encoder and "WebP") if x) or "passthrough"),
            ("Video H.264", self.h264_encoder or "unavailable"),
            ("Video AV1", self.av1_encoder or "unavailable"),
            ("JS fallback", self.browser_name if self.browser else "unavailable"),
            ("yt-dlp", "ready" if self.ytdlp else "unavailable (not installed)"),
        ]


def _find_browser() -> Tuple[Optional[str], str]:
    candidates = [
        ("Microsoft Edge", [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            "msedge",
            "microsoft-edge",
        ]),
        ("Google Chrome", [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
            "google-chrome",
            "chromium",
            "chromium-browser",
            "chrome",
        ]),
    ]
    for label, paths in candidates:
        for p in paths:
            if os.path.isabs(p):
                if os.path.isfile(p):
                    return p, label
            else:
                found = shutil.which(p)
                if found:
                    return found, label
    return None, "unavailable"


def _run_probe(cmd: Sequence[str], timeout: float = 8.0) -> bool:
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return p.returncode == 0
    except Exception:
        return False


def probe_tools(
    *,
    ffmpeg_path: Optional[str] = None,
    browser_path: Optional[str] = None,
    ytdlp_path: Optional[str] = None,
    skip_encoder_probes: bool = False,
) -> ToolCapabilities:
    """Detect tools and run tiny test encodes so we never blindly trust `ffmpeg -encoders`."""
    caps = ToolCapabilities()
    caps.ffmpeg = ffmpeg_path if ffmpeg_path is not None else shutil.which("ffmpeg")
    caps.ytdlp = ytdlp_path if ytdlp_path is not None else shutil.which("yt-dlp")
    if browser_path is not None:
        caps.browser = browser_path or None
        caps.browser_name = os.path.basename(browser_path) if browser_path else "unavailable"
    else:
        caps.browser, caps.browser_name = _find_browser()

    if not caps.ffmpeg or skip_encoder_probes:
        return caps

    ff = caps.ffmpeg
    # WebP image test
    if _run_probe([
        ff, "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=64x64:d=0.1",
        "-frames:v", "1", "-c:v", "libwebp", "-f", "webp", "pipe:1",
    ]):
        caps.webp_encoder = "libwebp"

    # AVIF still image test (muxer requires seekable file)
    with tempfile.TemporaryDirectory(prefix="easypan-probe-") as td:
        for enc, extra in (
            ("libaom-av1", ["-still-picture", "1", "-cpu-used", "8"]),
            ("libsvtav1", ["-preset", "10"]),
        ):
            out_path = os.path.join(td, f"{enc}.avif")
            if _run_probe([
                ff, "-y", "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=64x64:d=0.1",
                "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", enc, *extra, out_path,
            ]) and os.path.isfile(out_path) and os.path.getsize(out_path) > 0:
                caps.avif_encoder = enc
                break

    # H.264 video test (prefer Intel QSV hardware, fallback libx264)
    for enc, extra in (
        ("h264_qsv", ["-pix_fmt", "nv12"]),
        ("libx264", ["-pix_fmt", "yuv420p", "-preset", "veryfast"]),
    ):
        if _run_probe([
            ff, "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=320x240:d=0.2",
            "-frames:v", "5", "-c:v", enc, *extra,
            "-f", "mp4", "-movflags", "frag_keyframe+empty_moov", "pipe:1",
        ]):
            caps.h264_encoder = enc
            break

    # AV1 video test (prefer Intel Arc av1_qsv, fallback libsvtav1)
    for enc, extra in (
        ("av1_qsv", ["-pix_fmt", "nv12"]),
        ("libsvtav1", ["-pix_fmt", "yuv420p", "-preset", "10"]),
    ):
        if _run_probe([
            ff, "-v", "error", "-f", "lavfi", "-i", "color=c=blue:s=320x240:d=0.2",
            "-frames:v", "5", "-c:v", enc, *extra,
            "-f", "mp4", "-movflags", "frag_keyframe+empty_moov", "pipe:1",
        ]):
            caps.av1_encoder = enc
            break

    # AAC audio test
    if _run_probe([
        ff, "-v", "error", "-f", "lavfi", "-i", "anullsrc=r=44100:cl=mono",
        "-t", "0.2", "-c:a", "aac", "-f", "adts", "pipe:1",
    ]):
        caps.aac_encoder = "aac"

    return caps


# ---------------------------------------------------------------------------
# HTML simplification, charset detection, srcset/lazy-load, SVG sanitization
# ---------------------------------------------------------------------------

def decode_html_bytes(body: bytes, content_type: str) -> str:
    charset = None
    m = _CHARSET_RE.search(content_type or "")
    if m:
        charset = m.group(1).strip()
    if not charset:
        m2 = _META_CHARSET_RE.search(body[:4096])
        if m2:
            charset = m2.group(1).decode("ascii", errors="ignore").strip()
    for enc in (charset, "utf-8", "cp1252", "latin-1"):
        if not enc:
            continue
        try:
            return body.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def pick_srcset_url(srcset: str, target_width: int) -> Optional[str]:
    """Pick the srcset candidate closest to target_width without wasting upstream bytes on 4K."""
    if not srcset:
        return None
    candidates: List[Tuple[int, str]] = []
    # Split carefully on commas followed by whitespace and a URL-like token.
    for entry in re.split(r",\s+(?=\S)", srcset.strip()):
        parts = entry.strip().split()
        if not parts:
            continue
        u = parts[0]
        if not u or u.startswith("data:"):
            continue
        w = target_width
        if len(parts) >= 2:
            desc = parts[1].lower()
            if desc.endswith("w") and desc[:-1].isdigit():
                w = int(desc[:-1])
            elif desc.endswith("x"):
                try:
                    w = int(float(desc[:-1]) * 480)
                except ValueError:
                    w = target_width
        candidates.append((w, u))
    if not candidates:
        return None
    ge = [c for c in candidates if c[0] >= target_width]
    if ge:
        ge.sort(key=lambda c: c[0])
        return ge[0][1]
    candidates.sort(key=lambda c: c[0], reverse=True)
    return candidates[0][1]


def _safe_abs_http_url(base_url: str, raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith(("#", "javascript:", "vbscript:", "data:", "mailto:", "tel:")):
        return None
    try:
        abs_url = urllib.parse.urljoin(base_url, cleaned)
        validate_url(abs_url)
    except ValueError:  # includes BlockedUrlError
        return None
    return abs_url


def _q(val: str) -> str:
    return urllib.parse.quote(val, safe="")


def _turbo_page_href(abs_url: str, mode: str) -> str:
    return f"/p?u={_q(abs_url)}&m={_q(mode)}"


def _turbo_img_href(abs_url: str, mode: str) -> str:
    return f"/i?u={_q(abs_url)}&m={_q(mode)}"


def _turbo_player_href(abs_url: str, mode: str) -> str:
    return f"/player?u={_q(abs_url)}&m={_q(mode)}"


def _turbo_video_href(abs_url: str, mode: str, codec: str = "h264") -> str:
    return f"/v?u={_q(abs_url)}&m={_q(mode)}&codec={_q(codec)}"


@dataclasses.dataclass
class SimplifiedPage:
    title: str
    body_html: str
    text_chars: int
    had_scripts: bool
    needs_js_hint: bool
    media_urls: List[str]
    image_urls: List[str]


_DROP_WITH_CONTENT = {
    "script", "style", "iframe", "object", "embed", "applet",
    "canvas", "template", "svg", "head",
}
_VOID_TAGS = {"br", "hr", "img", "wbr"}
_HEAD_TAGS = {"title", "base", "meta", "link", "style", "script", "noscript", "template"}
_KEEP_TAGS = {
    "h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "section", "article",
    "main", "header", "footer", "nav", "aside", "blockquote", "pre", "code",
    "ul", "ol", "li", "dl", "dt", "dd", "table", "thead", "tbody", "tfoot",
    "tr", "th", "td", "caption", "figure", "figcaption", "details", "summary",
    "strong", "b", "em", "i", "u", "s", "small", "sub", "sup", "mark", "time",
    "br", "hr", "span", "a",
}


class _HtmlSimplifier(HTMLParser):
    def __init__(self, page_url: str, mode: str, *, av1_ready: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.base_url = page_url
        self.mode = mode
        self.target_width = 480 if mode == "low" else 720
        self.av1_ready = av1_ready

        self.title_parts: List[str] = []
        self._in_title = False
        self._in_head = False
        self._skip_depth = 0
        self._drop_tag_stack: List[str] = []
        self._open_tags: List[str] = []
        self._out: List[str] = []
        self._text_chars = 0
        self.had_scripts = False
        self._js_warning_seen = False
        self.media_urls: List[str] = []
        self.image_urls: List[str] = []
        self._seen_media = set()
        self._in_picture = False
        self._picture_src: Optional[str] = None
        self._in_media_tag: Optional[str] = None
        self._media_sources: List[str] = []
        self._media_poster: Optional[str] = None

    @staticmethod
    def _end_tag(tag: str) -> str:
        return "</nav></details>" if tag == "nav" else f"</{tag}>"

    def _add_media(self, abs_url: str) -> None:
        if abs_url not in self._seen_media:
            self._seen_media.add(abs_url)
            self.media_urls.append(abs_url)

    def _render_video_widget(self, media_url: str, is_audio: bool = False, poster: Optional[str] = None) -> str:
        self._add_media(media_url)
        player_href = html.escape(_turbo_player_href(media_url, self.mode), quote=True)
        orig_href = html.escape(media_url, quote=True)
        h264_src = html.escape(_turbo_video_href(media_url, self.mode, "h264"), quote=True)
        if is_audio:
            return (
                f'<div class="ep-media"><audio controls preload="none" src="{h264_src}"></audio>'
                f'<div class="ep-mmeta"><a href="{player_href}">Open in Turbo player</a> · '
                f'<a href="{orig_href}" rel="noopener noreferrer">Original media</a></div></div>'
            )
        sources = []
        if self.av1_ready:
            av1_src = html.escape(_turbo_video_href(media_url, self.mode, "av1"), quote=True)
            sources.append(f'<source src="{av1_src}" type="video/mp4; codecs=av01.0.04M.08,mp4a.40.2">')
        sources.append(f'<source src="{h264_src}" type="video/mp4; codecs=avc1.42E01E,mp4a.40.2">')
        poster_attr = ""
        if poster:
            poster_attr = f' poster="{html.escape(_turbo_img_href(poster, self.mode), quote=True)}"'
        return (
            f'<div class="ep-media"><video controls playsinline preload="none"{poster_attr}>'
            + "".join(sources)
            + f'</video><div class="ep-mmeta"><a href="{player_href}">Turbo player &amp; seek</a> · '
            f'<a href="{orig_href}" rel="noopener noreferrer">Original</a></div></div>'
        )

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            if k:
                attr_map[k.lower()] = v or ""

        if t == "script":
            self.had_scripts = True

        # Parse <head> metadata before skipping head content.
        if t == "head":
            self._in_head = True
            self._skip_depth += 1
            self._drop_tag_stack.append(t)
            return
        if self._in_head and t not in _HEAD_TAGS:
            # </head> is optional in HTML; without this the whole page would be dropped.
            self._in_head = self._in_title = False
            self._skip_depth = 0
            self._drop_tag_stack.clear()
        if self._in_head:
            if t == "title":
                self._in_title = True
            elif t == "base" and attr_map.get("href"):
                self.base_url = _safe_abs_http_url(self.page_url, attr_map["href"]) or self.base_url
            elif t == "meta":
                prop = (attr_map.get("property") or attr_map.get("name") or "").lower()
                if prop in ("og:video", "og:video:url", "og:video:secure_url", "twitter:player:stream"):
                    mu = _safe_abs_http_url(self.base_url, attr_map.get("content"))
                    if mu:
                        self._add_media(mu)
            return

        if self._skip_depth > 0:
            if t not in _VOID_TAGS:
                self._drop_tag_stack.append(t)
                self._skip_depth += 1
            return

        if t in _DROP_WITH_CONTENT:
            self._skip_depth = 1
            self._drop_tag_stack.append(t)
            return

        # Skip obvious ad/consent/tracker containers (never body/main/article).
        if t in ("div", "aside", "section", "dialog"):
            cls_id = f"{attr_map.get('class', '')} {attr_map.get('id', '')}"
            if cls_id.strip() and _AD_CLASS_RE.search(cls_id):
                self._skip_depth = 1
                self._drop_tag_stack.append(t)
                return

        if t == "picture":
            self._in_picture = True
            self._picture_src = None
            return

        if t in ("video", "audio"):
            self._in_media_tag = t
            self._media_sources = []
            self._media_poster = _safe_abs_http_url(self.base_url, attr_map.get("poster"))
            direct = _safe_abs_http_url(
                self.base_url, attr_map.get("src") or attr_map.get("data-src")
            )
            if direct:
                self._media_sources.append(direct)
            return

        if t == "source":
            if self._in_media_tag:
                su = _safe_abs_http_url(self.base_url, attr_map.get("src") or attr_map.get("data-src"))
                if su:
                    self._media_sources.append(su)
            elif self._in_picture and self._picture_src is None:
                ss = attr_map.get("srcset") or attr_map.get("data-srcset") or ""
                picked = pick_srcset_url(ss, self.target_width)
                self._picture_src = _safe_abs_http_url(self.base_url, picked)
            return

        if t == "img":
            # Skip 1x1 tracking pixels.
            w_attr, h_attr = attr_map.get("width", "").strip(), attr_map.get("height", "").strip()
            if (w_attr in ("0", "1") and h_attr in ("0", "1")) or w_attr == "1px":
                return
            chosen: Optional[str] = None
            for ss_key in ("data-srcset", "srcset"):
                if attr_map.get(ss_key):
                    picked = pick_srcset_url(attr_map[ss_key], self.target_width)
                    chosen = _safe_abs_http_url(self.base_url, picked)
                    if chosen:
                        break
            if not chosen:
                for key in ("data-src", "data-original", "data-lazy-src", "data-lazy", "data-url", "src"):
                    val = attr_map.get(key)
                    if val and not val.strip().startswith("data:"):
                        chosen = _safe_abs_http_url(self.base_url, val)
                        if chosen:
                            break
            if not chosen and self._picture_src:
                chosen = self._picture_src
            if not chosen:
                return
            self.image_urls.append(chosen)
            alt = html.escape(attr_map.get("alt", ""), quote=True)
            img_href = html.escape(_turbo_img_href(chosen, self.mode), quote=True)
            self._out.append(f'<img src="{img_href}" alt="{alt}" loading="lazy">')
            return

        if t == "a":
            href_raw = attr_map.get("href", "").strip()
            if href_raw.startswith("#"):
                safe_href = html.escape(href_raw, quote=True)
                self._out.append(f'<a href="{safe_href}">')
                self._open_tags.append("a")
                return
            abs_href = _safe_abs_http_url(self.base_url, href_raw)
            if abs_href:
                safe_href = html.escape(_turbo_page_href(abs_href, self.mode), quote=True)
                self._out.append(f'<a href="{safe_href}">')
                self._open_tags.append("a")
            return

        if t in _KEEP_TAGS:
            if t in _VOID_TAGS:
                self._out.append(f"<{t}>")
            else:
                extra = ""
                if t in ("td", "th"):
                    for span_attr in ("colspan", "rowspan"):
                        v = attr_map.get(span_attr, "").strip()
                        if v.isdigit():
                            extra += f' {span_attr}="{v}"'
                elif t == "a":
                    pass
                elif attr_map.get("id") and re.fullmatch(r"[A-Za-z0-9_.:-]+", attr_map["id"]):
                    extra += f' id="{html.escape(attr_map["id"], quote=True)}"'
                # Site menus come first in most pages; fold them so the content is on screen.
                self._out.append("<details><summary>Menu</summary><nav>" if t == "nav" else f"<{t}{extra}>")
                self._open_tags.append(t)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title" and self._in_title:
            self._in_title = False
            return
        if self._skip_depth > 0:
            if t == "head":
                self._in_head = False
            if self._drop_tag_stack and self._drop_tag_stack[-1] == t:
                self._drop_tag_stack.pop()
                self._skip_depth -= 1
            elif t in self._drop_tag_stack:
                while self._drop_tag_stack:
                    popped = self._drop_tag_stack.pop()
                    self._skip_depth -= 1
                    if popped == t:
                        break
            return

        if t == "picture":
            self._in_picture = False
            self._picture_src = None
            return

        if t in ("video", "audio") and self._in_media_tag == t:
            if self._media_sources:
                self._out.append(
                    self._render_video_widget(
                        self._media_sources[0], is_audio=(t == "audio"), poster=self._media_poster
                    )
                )
            self._in_media_tag = None
            self._media_sources = []
            self._media_poster = None
            return

        if t in _KEEP_TAGS and t not in _VOID_TAGS and t in self._open_tags:
            while self._open_tags:
                popped = self._open_tags.pop()
                self._out.append(self._end_tag(popped))
                if popped == t:
                    break

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._skip_depth > 0 or self._in_media_tag:
            return
        stripped = data.strip()
        if stripped:
            self._text_chars += len(stripped)
            low = stripped.lower()
            if "enable javascript" in low or "javascript is required" in low or "turn on javascript" in low:
                self._js_warning_seen = True
        self._out.append(html.escape(data, quote=False))

    def finish(self) -> SimplifiedPage:
        while self._open_tags:
            self._out.append(self._end_tag(self._open_tags.pop()))
        # Append og:video widgets if the page only exposed video in metadata.
        body = "".join(self._out)
        extra_media = []
        for mu in self.media_urls:
            if _turbo_player_href(mu, self.mode) not in body:
                extra_media.append(self._render_video_widget(mu))
        if extra_media:
            body = "".join(extra_media) + body
        # Collapse runs of whitespace between tags for smaller transfer.
        body = re.sub(r"\n{3,}", "\n\n", body)
        title = " ".join("".join(self.title_parts).split()) or urllib.parse.urlsplit(self.page_url).hostname or "Page"
        needs_js = (self._text_chars < 180 and self.had_scripts) or self._js_warning_seen
        return SimplifiedPage(
            title=title[:140],
            body_html=body,
            text_chars=self._text_chars,
            had_scripts=self.had_scripts,
            needs_js_hint=needs_js,
            media_urls=self.media_urls,
            image_urls=self.image_urls,
        )


def simplify_html(raw_html: str, page_url: str, mode: str, *, av1_ready: bool = False) -> SimplifiedPage:
    parser = _HtmlSimplifier(page_url, mode, av1_ready=av1_ready)
    parser.feed(raw_html)
    parser.close()
    return parser.finish()


def sanitize_svg(svg_bytes: bytes) -> bytes:
    """Strip executable tags/handlers/external refs from SVG before serving under sandbox CSP."""
    text = svg_bytes.decode("utf-8", errors="replace")
    text = re.sub(r"(?is)<script\b[^>]*>.*?</script>", "", text)
    text = re.sub(r"(?is)<foreignObject\b[^>]*>.*?</foreignObject>", "", text)
    text = re.sub(r"(?is)<(?:iframe|object|embed|animate|set)\b[^>]*/?>", "", text)
    text = re.sub(r"(?i)\s+on[a-z0-9_-]+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", "", text)
    text = re.sub(
        r"(?i)\s+(?:xlink:)?href\s*=\s*(?:\"[^\"]*\"|'[^']*')",
        "",
        text,
    )
    return text.encode("utf-8")


# ---------------------------------------------------------------------------
# Headless Edge/Chrome fallback with throwaway profile + guarded CONNECT proxy
# ---------------------------------------------------------------------------

async def _close_server(server: asyncio.AbstractServer, tasks: Iterable[asyncio.Task]) -> None:
    """Stop listening and cancel handlers; wait_closed() alone waits for them forever."""
    server.close()
    pending = [t for t in tasks if t is not asyncio.current_task()]
    for t in pending:
        t.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
    try:
        await asyncio.wait_for(server.wait_closed(), timeout=2.0)
    except asyncio.TimeoutError:
        pass


async def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    """Kill a browser and, on Windows, its child processes."""
    if proc.returncode is not None:
        return
    if os.name == "nt":
        try:
            await asyncio.to_thread(
                subprocess.run, ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
            )
        except Exception:
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=3.0)
    except asyncio.TimeoutError:
        pass


async def _remove_profile(path: str) -> None:
    # Windows keeps profile files locked for a moment after the browser exits.
    for _ in range(10):
        await asyncio.to_thread(shutil.rmtree, path, True)
        if not os.path.exists(path):
            return
        await asyncio.sleep(0.3)


class _GuardedBrowserProxy:
    """Ephemeral 127.0.0.1 HTTP/CONNECT proxy that blocks SSRF targets from headless browsers."""

    def __init__(self, client: GuardedHttpClient) -> None:
        self._client = client
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: set = set()
        self.port: int = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def close(self) -> None:
        if self._server is not None:
            await _close_server(self._server, self._tasks)
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_writer: Optional[asyncio.StreamWriter] = None
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = raw.decode("latin-1", errors="replace").split("\r\n")
            parts = lines[0].split()
            if len(parts) < 3:
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                await writer.drain()
                return
            method, target = parts[0].upper(), parts[1]
            if method == "CONNECT":
                if ":" in target:
                    host, port_s = target.rsplit(":", 1)
                    port = int(port_s)
                else:
                    host, port = target, 443
                host = host.strip("[]")
                if port not in (80, 443):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    await writer.drain()
                    return
                try:
                    pinned_ip = await self._client.resolve_and_pin(host, port)
                except (BlockedUrlError, FetchError):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    await writer.drain()
                    return
                up_r, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(pinned_ip, port), timeout=10.0
                )
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()

                async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                    try:
                        while True:
                            data = await src.read(32768)
                            if not data:
                                break
                            dst.write(data)
                            await dst.drain()
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.close()
                        except Exception:
                            pass

                await asyncio.gather(pipe(reader, upstream_writer), pipe(up_r, writer))
            else:
                # Plain HTTP proxy request
                try:
                    parsed = validate_url(target)
                    host = parsed.hostname or ""
                    port = parsed.port or 80
                    if port not in (80, 443):
                        raise BlockedUrlError("Port blocked")
                    pinned_ip = await self._client.resolve_and_pin(host, port)
                except (BlockedUrlError, FetchError):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    await writer.drain()
                    return
                up_r, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(pinned_ip, port), timeout=10.0
                )
                path = _request_target(parsed)
                req_lines = [f"{method} {path} HTTP/1.1"]
                for ln in lines[1:]:
                    if not ln:
                        continue
                    low = ln.lower()
                    if low.startswith(("proxy-", "cookie:", "connection:", "keep-alive:")):
                        continue
                    req_lines.append(ln)
                # One request per connection: a reused one could carry a different host.
                req_lines.append("Connection: close")
                upstream_writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1"))
                await upstream_writer.drain()
                while True:
                    data = await up_r.read(32768)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
        except Exception:
            pass
        finally:
            self._tasks.discard(task)
            if upstream_writer is not None:
                try:
                    upstream_writer.close()
                except Exception:
                    pass
            try:
                writer.close()
            except Exception:
                pass


async def render_dom_with_browser(
    browser_path: str, url: str, client: GuardedHttpClient, timeout: float = BROWSER_TIMEOUT
) -> str:
    """Render a JS-only page using Edge/Chrome --dump-dom with throwaway profile & sandbox ON."""
    parsed = validate_url(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    await client.resolve_and_pin(host, port)

    proxy = _GuardedBrowserProxy(client)
    proxy_port = await proxy.start()
    tmp_dir = tempfile.mkdtemp(prefix="easypan-dom-")
    proc: Optional[asyncio.subprocess.Process] = None
    try:
        argv = [
            browser_path,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--disable-component-update",
            f"--timeout={int(timeout * 600)}",  # print what has loaded if the page never settles
            "--virtual-time-budget=6000",
            f"--proxy-server=http://127.0.0.1:{proxy_port}",
            # Chromium skips the proxy for loopback and link-local unless told not to,
            # which would let page scripts reach services on this PC.
            "--proxy-bypass-list=<-loopback>",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            f"--user-data-dir={tmp_dir}",
            "--dump-dom",
            url,
        ]
        errors_path = os.path.join(tmp_dir, "easypan-stderr.log")
        with open(errors_path, "wb") as errors:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=errors,
            )
        dom = bytearray()

        async def read_dom(out: asyncio.StreamReader) -> None:
            # The browser can linger for many seconds after printing, so stop at the end tag.
            while not dom[-64:].rstrip().endswith(b"</html>"):
                chunk = await out.read(65536)
                if not chunk:
                    return
                dom.extend(chunk)
                if len(dom) > 2 * MAX_PAGE_BYTES:
                    raise FetchError("Rendered page exceeded size limit", status=413)

        assert proc.stdout is not None
        await asyncio.wait_for(read_dom(proc.stdout), timeout=timeout)
        if not dom.strip():
            with open(errors_path, "rb") as errors:
                reason = errors.read(4000).decode("utf-8", errors="replace").strip()
            raise FetchError(f"Headless browser failed to render page: {reason or 'no error given'}")
        return dom.decode("utf-8", errors="replace")
    except asyncio.TimeoutError as exc:
        raise FetchError("Headless browser render timed out", status=504) from exc
    finally:
        if proc is not None:
            await _kill_tree(proc)
        await proxy.close()
        await _remove_profile(tmp_dir)


# ---------------------------------------------------------------------------
# Image LRU cache + ffmpeg WebP/AVIF transcoder
# ---------------------------------------------------------------------------

class ImageCache:
    def __init__(self, max_items: int = IMAGE_CACHE_MAX_ITEMS, max_bytes: int = IMAGE_CACHE_MAX_BYTES) -> None:
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._entries: collections.OrderedDict[Tuple[str, str, str], Tuple[str, bytes, bool]] = collections.OrderedDict()
        self._bytes = 0

    def get(self, key: Tuple[str, str, str]) -> Optional[Tuple[str, bytes, bool]]:
        val = self._entries.get(key)
        if val is not None:
            self._entries.move_to_end(key)
        return val

    def put(self, key: Tuple[str, str, str], content_type: str, data: bytes, is_svg: bool = False) -> None:
        if len(data) > self._max_bytes // 2:
            return
        old = self._entries.pop(key, None)
        if old is not None:
            self._bytes -= len(old[1])
        self._entries[key] = (content_type, data, is_svg)
        self._bytes += len(data)
        while len(self._entries) > self._max_items or self._bytes > self._max_bytes:
            _, evicted = self._entries.popitem(last=False)
            self._bytes -= len(evicted[1])


def _looks_like_svg(content_type: str, data: bytes) -> bool:
    ct = (content_type or "").lower()
    if "svg" in ct:
        return True
    head = data[:512].lstrip().lower()
    return head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head)


def _safe_image_mime(content_type: str, data: bytes) -> str:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in ("image/jpeg", "image/png", "image/webp", "image/avif", "image/gif", "image/x-icon", "image/vnd.microsoft.icon"):
        return ct
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG"):
        return "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"GIF8"):
        return "image/gif"
    if len(data) >= 12 and data[4:8] == b"ftyp" and b"avif" in data[8:16]:
        return "image/avif"
    return "application/octet-stream"


def _may_have_alpha(data: bytes) -> bool:
    """AVIF output here is opaque yuv420p, so transparent sources must go to WebP."""
    if data.startswith(b"\x89PNG"):
        idat = data.find(b"IDAT")
        return data[25:26] in (b"\x04", b"\x06") or b"tRNS" in data[: idat if idat > 0 else 4096]
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return data[12:16] == b"VP8L" or (data[12:16] == b"VP8X" and bool(data[20] & 0x10))
    return data.startswith(b"GIF8")


async def transcode_image(
    data: bytes,
    orig_ct: str,
    mode: str,
    accept_header: str,
    caps: ToolCapabilities,
) -> Tuple[str, bytes, bool]:
    """Return (content_type, bytes, is_svg). Always sends original if transcode is not smaller."""
    if _looks_like_svg(orig_ct, data):
        return "image/svg+xml", sanitize_svg(data), True

    safe_orig_ct = _safe_image_mime(orig_ct, data)
    if not caps.ffmpeg or len(data) < 512:
        return safe_orig_ct, data, False

    accept = (accept_header or "").lower()
    target_w = 480 if mode == "low" else 720
    vf = f"scale='min({target_w},iw)':-2"

    want_avif = (
        "image/avif" in accept
        and caps.avif_encoder is not None
        and not (caps.webp_encoder and "image/webp" in accept and _may_have_alpha(data))
    )
    want_webp = "image/webp" in accept and caps.webp_encoder is not None

    if want_avif:
        with tempfile.TemporaryDirectory(prefix="easypan-avif-") as td:
            out_path = os.path.join(td, "out.avif")
            if caps.avif_encoder == "libaom-av1":
                crf = "44" if mode == "low" else "36"
                enc_args = ["-c:v", "libaom-av1", "-still-picture", "1", "-crf", crf, "-cpu-used", "8"]
            else:
                crf = "46" if mode == "low" else "38"
                enc_args = ["-c:v", "libsvtav1", "-crf", crf, "-preset", "10"]
            argv = [
                caps.ffmpeg, "-y", "-v", "error",
                "-protocol_whitelist", "pipe", "-format_whitelist", FFMPEG_IMAGE_FORMATS,
                "-max_pixels", FFMPEG_MAX_PIXELS,
                "-i", "pipe:0",
                "-frames:v", "1",
                "-vf", f"{vf},format=yuv420p",
                *enc_args,
                out_path,
            ]
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.wait_for(proc.communicate(input=data), timeout=15.0)
                if proc.returncode == 0 and os.path.isfile(out_path):
                    out = open(out_path, "rb").read()
                    if 0 < len(out) < len(data):
                        return "image/avif", out, False
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass

    if want_webp or (not want_avif and caps.webp_encoder is not None and "*/*" in accept):
        q = "46" if mode == "low" else "68"
        argv = [
            caps.ffmpeg, "-v", "error",
            "-protocol_whitelist", "pipe", "-format_whitelist", FFMPEG_IMAGE_FORMATS,
            "-max_pixels", FFMPEG_MAX_PIXELS,
            "-i", "pipe:0",
            "-frames:v", "1",
            "-vf", vf,
            "-c:v", "libwebp",
            "-quality", q,
            "-compression_level", "4",
            "-f", "webp",
            "pipe:1",
        ]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(input=data), timeout=15.0)
            if proc.returncode == 0 and 0 < len(stdout) < len(data):
                return "image/webp", stdout, False
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass

    return safe_orig_ct, data, False


# ---------------------------------------------------------------------------
# HLS / DASH playlist parsing (guarded, SSRF-safe, DRM-refusing)
# ---------------------------------------------------------------------------

class DrmUnsupportedError(Exception):
    """Raised when a media manifest requires DRM."""


def _parse_hls_master(text: str, base_url: str, target_height: int) -> Optional[str]:
    """Return best variant URL <= target_height (or lowest bandwidth if all exceed)."""
    variants: List[Tuple[int, int, str]] = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("#EXT-X-STREAM-INF:"):
            bw_m = re.search(r"BANDWIDTH=(\d+)", ln)
            res_m = re.search(r"RESOLUTION=\d+x(\d+)", ln)
            bw = int(bw_m.group(1)) if bw_m else 0
            h = int(res_m.group(1)) if res_m else 0
            if i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                u = urllib.parse.urljoin(base_url, lines[i + 1])
                variants.append((h, bw, u))
                i += 2
                continue
        i += 1
    if not variants:
        return None
    # Prefer a variant close to 720p/target_height so we don't download 4K needlessly.
    suitable = [v for v in variants if 0 < v[0] <= max(720, target_height)]
    if suitable:
        suitable.sort(key=lambda v: (v[0], v[1]), reverse=True)
        return suitable[0][2]
    variants.sort(key=lambda v: (v[0] or 99999, v[1]))
    return variants[0][2]


def _parse_hls_media(text: str, base_url: str) -> Tuple[Optional[str], List[Tuple[float, str]]]:
    """Parse HLS media playlist -> (init_map_url, [(duration_sec, seg_url), ...])."""
    init_url: Optional[str] = None
    segments: List[Tuple[float, str]] = []
    cur_dur = 0.0
    for raw in text.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if ln.startswith("#EXT-X-KEY:"):
            if "METHOD=NONE" not in ln.upper():
                raise DrmUnsupportedError("Encrypted/DRM HLS streams are not supported")
        elif ln.startswith("#EXT-X-BYTERANGE:"):
            raise FetchError("Byte-range HLS playlists are not supported", status=415)
        elif ln.startswith("#EXT-X-MAP:"):
            m = re.search(r'URI="([^"]+)"', ln)
            if m:
                init_url = urllib.parse.urljoin(base_url, m.group(1))
        elif ln.startswith("#EXTINF:"):
            val = ln[8:].split(",", 1)[0].strip()
            try:
                cur_dur = float(val)
            except ValueError:
                cur_dur = 0.0
        elif not ln.startswith("#"):
            segments.append((cur_dur, urllib.parse.urljoin(base_url, ln)))
            cur_dur = 0.0
    return init_url, segments


def _parse_dash_manifest(text: str, base_url: str) -> str:
    """Extract a direct non-DRM video BaseURL from a simple DASH MPD manifest."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise FetchError("Malformed DASH manifest") from exc
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "ContentProtection":
            raise DrmUnsupportedError("DRM-protected DASH streams are not supported")
    candidates: List[Tuple[int, str]] = []
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "Representation":
            mime = (elem.attrib.get("mimeType") or "").lower()
            if mime and not mime.startswith("video/"):
                continue
            h = int(elem.attrib.get("height") or 0)
            for child in elem:
                if child.tag.rsplit("}", 1)[-1] == "BaseURL" and child.text:
                    candidates.append((h, urllib.parse.urljoin(base_url, child.text.strip())))
    if not candidates:
        raise FetchError("Unsupported segmented DASH manifest (only direct BaseURL MPD supported)", status=415)
    suitable = [c for c in candidates if 0 < c[0] <= 720]
    if suitable:
        suitable.sort(key=lambda c: c[0], reverse=True)
        return suitable[0][1]
    candidates.sort(key=lambda c: c[0] or 99999)
    return candidates[0][1]


def _ffmpeg_video_args(
    caps: ToolCapabilities,
    *,
    mode: str,
    codec: str,
    audio_only: bool,
    ss: float,
    input_spec: str,
    protocol_whitelist: str,
) -> List[str]:
    argv = [caps.ffmpeg or "ffmpeg", "-v", "error", "-protocol_whitelist", protocol_whitelist,
            "-format_whitelist", FFMPEG_MEDIA_FORMATS]
    if ss > 0 and input_spec != "pipe:0":
        argv += ["-ss", f"{ss:.2f}"]
    argv += ["-i", input_spec]
    if ss > 0 and input_spec == "pipe:0":
        argv += ["-ss", f"{ss:.2f}"]

    if audio_only:
        ab = "32k" if mode == "low" else "64k"
        argv += [
            "-vn",
            "-c:a", caps.aac_encoder or "aac",
            "-b:a", ab,
            "-ac", "1" if mode == "low" else "2",
            "-f", "mp4",
            "-movflags", "frag_keyframe+empty_moov+default_base_moof",
            "pipe:1",
        ]
        return argv

    if mode == "low":
        max_h, fps, gop = 360, 24, 48
        v_h264, max_h264, buf_h264 = "240k", "300k", "450k"
        v_av1, max_av1, buf_av1 = "200k", "250k", "400k"
        ab, ac = "48k", "1"
    else:
        max_h, fps, gop = 480, 30, 60
        v_h264, max_h264, buf_h264 = "520k", "620k", "900k"
        v_av1, max_av1, buf_av1 = "420k", "520k", "800k"
        ab, ac = "64k", "2"

    use_av1 = (codec == "av1" and caps.av1_encoder is not None)
    if use_av1:
        enc = caps.av1_encoder
        pix = "nv12" if enc == "av1_qsv" else "yuv420p"
        vf = f"scale=-2:'min({max_h},ih)',fps={fps},format={pix}"
        v_args = ["-vf", vf, "-c:v", enc, "-b:v", v_av1, "-maxrate", max_av1, "-bufsize", buf_av1, "-g", str(gop)]
        if enc == "libsvtav1":
            v_args += ["-preset", "10"]
    else:
        enc = caps.h264_encoder or "libx264"
        pix = "nv12" if enc == "h264_qsv" else "yuv420p"
        vf = f"scale=-2:'min({max_h},ih)',fps={fps},format={pix}"
        v_args = ["-vf", vf, "-c:v", enc, "-b:v", v_h264, "-maxrate", max_h264, "-bufsize", buf_h264, "-g", str(gop)]
        if enc == "libx264":
            v_args += ["-preset", "veryfast", "-tune", "zerolatency"]

    argv += [
        *v_args,
        "-c:a", caps.aac_encoder or "aac",
        "-b:a", ab,
        "-ac", ac,
        "-f", "mp4",
        "-movflags", "frag_keyframe+empty_moov+default_base_moof",
        "pipe:1",
    ]
    return argv


# ---------------------------------------------------------------------------
# HTML templates (light/dark, zero JS, strict CSP)
# ---------------------------------------------------------------------------

_BASE_CSS = """
:root{color-scheme:light dark;--bg:#faf9f5;--fg:#1c1b18;--muted:#68645b;--card:#f1efe8;--line:#dcd8ce;--acc:#1b6d46}
@media(prefers-color-scheme:dark){:root{--bg:#141412;--fg:#eceae2;--muted:#9d988c;--card:#1e1e1a;--line:#32312b;--acc:#42b87a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,sans-serif}
.wrap{max-width:720px;margin:0 auto;padding:12px 14px 36px}
.bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding:8px 12px;background:var(--card);border-bottom:1px solid var(--line);font-size:14px}
.bar form{display:flex;flex:1;min-width:180px;gap:6px}
input[type=text],input[type=number],select{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
input[type=text]{flex:1;min-width:120px}
button,.btn{background:var(--acc);color:var(--bg);border:0;border-radius:8px;padding:7px 12px;font:inherit;font-weight:600;text-decoration:none;cursor:pointer;display:inline-block}
.btn.sec{background:transparent;color:var(--fg);border:1px solid var(--line);font-weight:500}
a{color:var(--acc)}
h1,h2,h3{line-height:1.25}
img,video,audio{max-width:100%;height:auto;border-radius:6px}
pre{overflow-x:auto;background:var(--card);padding:10px;border-radius:8px;font-size:13px}
table{border-collapse:collapse;width:100%;font-size:14px;display:block;overflow-x:auto}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left}
blockquote{margin:12px 0;padding:4px 12px;border-left:3px solid var(--line);color:var(--muted)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:12px 0}
.note{font-size:13px;color:var(--muted)}
.grid{display:grid;grid-template-columns:1fr auto;gap:6px 12px;font-size:14px}
.ep-media{margin:12px 0;padding:10px;background:var(--card);border:1px solid var(--line);border-radius:10px}
.ep-mmeta{margin-top:6px;font-size:13px;color:var(--muted)}
"""


def _parse_ss(qs: Dict[str, List[str]]) -> float:
    try:
        ss = float(qs.get("ss", ["0"])[0])
    except ValueError:
        return 0.0
    return min(ss, 86400.0) if ss > 0 else 0.0  # NaN compares false


def _render_home_html(caps: Optional[ToolCapabilities]) -> bytes:
    rows = "".join(
        f"<div>{html.escape(k)}</div><div class='note'>{html.escape(v)}</div>"
        for k, v in (caps.summary_rows() if caps else [("Checking tools", "reload in a few seconds")])
    )
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>EasyPan Turbo</title><style>{_BASE_CSS}</style></head>
<body><div class="wrap">
<h1>EasyPan Turbo</h1>
<p class="note">PC-side compression proxy for Bluetooth. Pages, images, and videos are fetched over HTTPS on your PC, shrunk, and sent over the tunnel.</p>
<form class="card" action="/go" method="get">
  <div style="display:flex;gap:6px;flex-wrap:wrap">
    <input type="text" name="q" placeholder="Enter URL or search…" required autofocus>
    <select name="m" aria-label="Quality">
      <option value="balanced" selected>Balanced (720px / 480p)</option>
      <option value="low">Low (480px / 360p)</option>
    </select>
    <button type="submit">Go</button>
  </div>
</form>
<div class="card">
  <strong>Tools on this PC</strong>
  <div class="grid" style="margin-top:8px">{rows}</div>
</div>
<p class="note">Browser-only opt-in proxy. Cookies and logins are never sent or stored. Normal tunnel traffic outside this page stays untouched.</p>
</div></body></html>"""
    return doc.encode("utf-8")


def _render_page_html(
    page: SimplifiedPage,
    orig_url: str,
    mode: str,
    caps: ToolCapabilities,
    *,
    used_js: bool = False,
) -> bytes:
    other_mode = "low" if mode == "balanced" else "balanced"
    other_label = "Low" if other_mode == "low" else "Balanced"
    toggle_href = html.escape(_turbo_page_href(orig_url, other_mode), quote=True)
    orig_href = html.escape(orig_url, quote=True)
    url_val = html.escape(orig_url, quote=True)
    js_btn = ""
    if caps.browser and not used_js:
        js_href = html.escape(f"/p?u={_q(orig_url)}&m={_q(mode)}&js=1", quote=True)
        js_btn = f'<a class="btn sec" href="{js_href}">Render JS</a>'
    js_banner = ""
    if page.needs_js_hint and not used_js:
        if caps.browser:
            js_href = html.escape(f"/p?u={_q(orig_url)}&m={_q(mode)}&js=1", quote=True)
            js_banner = (
                f'<div class="card">This page looks JavaScript-heavy. '
                f'<a class="btn" href="{js_href}">Render with headless {html.escape(caps.browser_name)}</a></div>'
            )
        else:
            js_banner = '<div class="card note">This page appears to require JavaScript, and no headless browser is installed on the PC.</div>'
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(page.title)} — EasyPan Turbo</title><style>{_BASE_CSS}</style></head>
<body>
<div class="bar">
  <a class="btn sec" href="/">Turbo</a>
  <form action="/go" method="get">
    <input type="text" name="q" value="{url_val}">
    <input type="hidden" name="m" value="{html.escape(mode, quote=True)}">
    <button type="submit">Go</button>
  </form>
  <a class="btn sec" href="{toggle_href}">{other_label}</a>
  {js_btn}
  <a class="btn sec" href="{orig_href}" rel="noopener noreferrer">Open original</a>
</div>
<div class="wrap">
{js_banner}
<article>{page.body_html}</article>
</div></body></html>"""
    return doc.encode("utf-8")


def _render_player_html(
    media_url: str, mode: str, caps: ToolCapabilities, *, ss: float = 0.0
) -> bytes:
    other_mode = "low" if mode == "balanced" else "balanced"
    other_label = "Low (360p)" if other_mode == "low" else "Balanced (480p)"
    orig_href = html.escape(media_url, quote=True)
    h264_src = html.escape(f"/v?u={_q(media_url)}&m={_q(mode)}&codec=h264&ss={int(ss)}", quote=True)
    sources = []
    if caps.av1_encoder:
        av1_src = html.escape(f"/v?u={_q(media_url)}&m={_q(mode)}&codec=av1&ss={int(ss)}", quote=True)
        sources.append(f'<source src="{av1_src}" type="video/mp4; codecs=av01.0.04M.08,mp4a.40.2">')
    sources.append(f'<source src="{h264_src}" type="video/mp4; codecs=avc1.42E01E,mp4a.40.2">')
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Turbo Player — EasyPan</title><style>{_BASE_CSS}</style></head>
<body>
<div class="bar">
  <a class="btn sec" href="/">Turbo</a>
  <a class="btn sec" href="/player?u={html.escape(_q(media_url), quote=True)}&amp;m={other_mode}&amp;ss={int(ss)}">{other_label}</a>
  <a class="btn sec" href="{orig_href}" rel="noopener noreferrer">Open original</a>
</div>
<div class="wrap">
  <div class="card">
    <video controls playsinline preload="metadata" style="width:100%">{"".join(sources)}</video>
    <form action="/player" method="get" style="display:flex;gap:6px;align-items:center;margin-top:10px;flex-wrap:wrap">
      <input type="hidden" name="u" value="{orig_href}">
      <input type="hidden" name="m" value="{html.escape(mode, quote=True)}">
      <label class="note" for="ss">Start at (sec):</label>
      <input id="ss" type="number" name="ss" min="0" value="{int(ss)}" style="width:90px">
      <button type="submit">Jump</button>
    </form>
    <p class="note">Streaming fragmented MP4 ({html.escape(mode)}). Timeline byte-range scrubbing is not supported while transcoding live; use Start at (sec) above to jump. Late jumps in long files are slow because the PC reads from the beginning.</p>
  </div>
</div></body></html>"""
    return doc.encode("utf-8")


def _render_error_html(title: str, detail: str, orig_url: Optional[str] = None) -> bytes:
    orig_link = ""
    if orig_url:
        try:
            validate_url(orig_url)
            orig_link = f'<p><a class="btn sec" href="{html.escape(orig_url, quote=True)}" rel="noopener noreferrer">Open original</a></p>'
        except BlockedUrlError:
            pass
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} — EasyPan Turbo</title><style>{_BASE_CSS}</style></head>
<body><div class="bar"><a class="btn sec" href="/">Turbo</a></div>
<div class="wrap"><div class="card"><h2>{html.escape(title)}</h2>
<p>{html.escape(detail)}</p>{orig_link}</div></div></body></html>"""
    return doc.encode("utf-8")


# ---------------------------------------------------------------------------
# Turbo HTTP/1.1 Server
# ---------------------------------------------------------------------------

class TurboServer:
    """Stdlib asyncio HTTP/1.1 server for EasyPan Turbo on 127.0.0.1:<ephemeral>."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        client: Optional[GuardedHttpClient] = None,
        capabilities: Optional[ToolCapabilities] = None,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.port = 0
        self.client = client or GuardedHttpClient()
        self.caps = capabilities
        self.image_cache = ImageCache()
        self._img_sem = asyncio.Semaphore(IMAGE_CONCURRENCY)
        self._vid_sem = asyncio.Semaphore(VIDEO_CONCURRENCY)
        self._browser_sem = asyncio.Semaphore(BROWSER_CONCURRENCY)
        self._tasks: set = set()
        self._probe_task: Optional[asyncio.Task] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self.active_ffmpeg_procs: set = set()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_conn, self.host, self.requested_port)
        self.port = self._server.sockets[0].getsockname()[1]
        if self.caps is None:
            # Test encodes take seconds. Do not hold up the Bluetooth listener for them.
            self._probe_task = asyncio.create_task(self._probe())
        _log(f"Listening on {self.host}:{self.port}")
        return self.port

    async def _probe(self) -> None:
        try:
            self.caps = await asyncio.to_thread(probe_tools)
        except Exception as exc:
            _log(f"Tool check failed ({exc!r}); serving text-only pages")
            self.caps = ToolCapabilities()
        _log("Tools: " + ", ".join(f"{k}={v}" for k, v in self.caps.summary_rows()))

    async def close(self) -> None:
        if self._probe_task is not None:
            self._probe_task.cancel()
        for proc in list(self.active_ffmpeg_procs):
            try:
                proc.kill()
            except Exception:
                pass
        if self._server is not None:
            await _close_server(self._server, self._tasks)
            self._server = None

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
        csp: Optional[str] = None,
    ) -> None:
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
            "Connection: close",
        ]
        if csp:
            hdrs.append(f"Content-Security-Policy: {csp}")
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs.append(f"{k}: {v}")
        writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body)
        await writer.drain()

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return

        try:
            head = raw.decode("latin-1", errors="replace")
            lines = head.split("\r\n")
            req_parts = lines[0].split()
            if len(req_parts) < 2:
                await self._send_response(writer, 400, "Bad Request", b"Bad Request", "text/plain")
                return
            method, target = req_parts[0].upper(), req_parts[1]
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            # DNS rebinding defense: strictly validate Host header.
            if not is_allowed_request_host(headers.get("host", ""), self.port):
                await self._send_response(
                    writer, 403, "Forbidden",
                    _render_error_html("Forbidden Host", "Invalid Host header."),
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
                return

            if method not in ("GET", "HEAD"):
                await self._send_response(writer, 405, "Method Not Allowed", b"Method Not Allowed", "text/plain")
                return

            parsed = urllib.parse.urlsplit(target)
            path = parsed.path or "/"
            qs = urllib.parse.parse_qs(parsed.query)
            mode = qs.get("m", ["balanced"])[0].lower()
            if mode not in ("balanced", "low"):
                mode = "balanced"

            if path == "/":
                body = _render_home_html(self.caps)
                await self._send_response(
                    writer, 200, "OK", b"" if method == "HEAD" else body,
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
            elif path == "/go":
                await self._handle_go(writer, qs, mode)
            elif path == "/p":
                await self._handle_page(writer, qs, mode, head_only=(method == "HEAD"))
            elif path == "/i":
                await self._handle_image(writer, qs, mode, headers.get("accept", "*/*"), head_only=(method == "HEAD"))
            elif path == "/player":
                await self._handle_player(writer, qs, mode)
            elif path == "/v":
                await self._handle_video(reader, writer, qs, mode, headers.get("accept", "*/*"))
            else:
                await self._send_response(
                    writer, 404, "Not Found",
                    _render_error_html("Not Found", "Unknown Turbo route."),
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
        except Exception:
            try:
                await self._send_response(
                    writer, 500, "Internal Server Error",
                    _render_error_html("Internal Error", "Unexpected server error."),
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_go(self, writer: asyncio.StreamWriter, qs: Dict[str, List[str]], mode: str) -> None:
        raw_q = (qs.get("q", [""])[0]).strip()
        if not raw_q:
            await self._send_response(
                writer, 302, "Found", b"", "text/plain", extra_headers={"Location": "/"}
            )
            return
        if re.match(r"^https?://", raw_q, re.IGNORECASE):
            target = raw_q
        elif " " not in raw_q and "." in raw_q:
            target = "https://" + raw_q
        else:
            target = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote_plus(raw_q)
        await self._send_response(
            writer, 302, "Found", b"", "text/plain",
            extra_headers={"Location": _turbo_page_href(target, mode)},
        )

    async def _handle_page(
        self, writer: asyncio.StreamWriter, qs: Dict[str, List[str]], mode: str, *, head_only: bool
    ) -> None:
        url = (qs.get("u", [""])[0]).strip()
        want_js = qs.get("js", ["0"])[0] == "1"
        caps = self.caps or ToolCapabilities()
        try:
            validate_url(url)
        except BlockedUrlError as exc:
            await self._send_response(
                writer, 403, "Forbidden",
                _render_error_html("Blocked URL", str(exc)),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return

        if want_js and caps.browser:
            try:
                async with self._browser_sem:
                    dom = await render_dom_with_browser(caps.browser, url, self.client)
                page = simplify_html(dom, url, mode, av1_ready=bool(caps.av1_encoder))
                body = _render_page_html(page, url, mode, caps, used_js=True)
                await self._send_response(
                    writer, 200, "OK", b"" if head_only else body,
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
                return
            except (BlockedUrlError, FetchError) as exc:
                status = 403 if isinstance(exc, BlockedUrlError) else exc.status
                await self._send_response(
                    writer, status, "Error",
                    _render_error_html("JS Render Failed", str(exc), url),
                    "text/html; charset=utf-8", csp=HTML_CSP,
                )
                return

        try:
            resp = await self.client.fetch(
                url,
                accept="text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.5",
                max_bytes=MAX_PAGE_BYTES,
                timeout=FETCH_TIMEOUT,
            )
        except BlockedUrlError as exc:
            await self._send_response(
                writer, 403, "Forbidden",
                _render_error_html("Blocked URL", str(exc)),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return
        except FetchError as exc:
            await self._send_response(
                writer, exc.status, "Bad Gateway",
                _render_error_html("Fetch Failed", str(exc), url),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return

        ct = resp.headers.get("content-type", "").lower()
        final_url = resp.url
        if resp.status >= 400:
            await self._send_response(
                writer, resp.status, "Upstream Error",
                _render_error_html(
                    f"Upstream returned HTTP {resp.status}",
                    "The target site rejected or could not serve this page to the PC proxy.",
                    final_url,
                ),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return
        if ct.startswith("image/"):
            await self._send_response(
                writer, 302, "Found", b"", "text/plain",
                extra_headers={"Location": _turbo_img_href(final_url, mode)},
            )
            return
        if (
            ct.startswith(("video/", "audio/"))
            or "mpegurl" in ct
            or "dash+xml" in ct
            or final_url.lower().split("?", 1)[0].endswith((".mp4", ".webm", ".mkv", ".m3u8", ".mpd", ".mp3", ".m4a"))
        ):
            await self._send_response(
                writer, 302, "Found", b"", "text/plain",
                extra_headers={"Location": _turbo_player_href(final_url, mode)},
            )
            return

        if "text/plain" in ct or "application/json" in ct:
            text = decode_html_bytes(resp.body, ct)
            page = SimplifiedPage(
                title=urllib.parse.urlsplit(final_url).hostname or "Text",
                body_html=f"<pre>{html.escape(text)}</pre>",
                text_chars=len(text),
                had_scripts=False,
                needs_js_hint=False,
                media_urls=[],
                image_urls=[],
            )
            body = _render_page_html(page, final_url, mode, caps)
            await self._send_response(
                writer, 200, "OK", b"" if head_only else body,
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return

        raw_html = decode_html_bytes(resp.body, ct)
        page = simplify_html(raw_html, final_url, mode, av1_ready=bool(caps.av1_encoder))
        body = _render_page_html(page, final_url, mode, caps)
        await self._send_response(
            writer, 200, "OK", b"" if head_only else body,
            "text/html; charset=utf-8", csp=HTML_CSP,
        )

    async def _handle_image(
        self,
        writer: asyncio.StreamWriter,
        qs: Dict[str, List[str]],
        mode: str,
        accept_header: str,
        *,
        head_only: bool,
    ) -> None:
        url = (qs.get("u", [""])[0]).strip()
        caps = self.caps or ToolCapabilities()
        try:
            validate_url(url)
        except BlockedUrlError:
            await self._send_response(writer, 403, "Forbidden", b"Blocked URL", "text/plain")
            return

        acc_low = accept_header.lower()
        fmt_key = "avif" if ("image/avif" in acc_low and caps.avif_encoder) else (
            "webp" if ("image/webp" in acc_low and caps.webp_encoder) else "orig"
        )
        cache_key = (url, mode, fmt_key)
        cached = self.image_cache.get(cache_key)
        if cached is not None:
            ct, data, is_svg = cached
            await self._send_response(
                writer, 200, "OK", b"" if head_only else data, ct,
                csp=SVG_CSP if is_svg else "default-src 'none'",
                extra_headers={"Cache-Control": "public, max-age=600"},
            )
            return

        async with self._img_sem:
            cached = self.image_cache.get(cache_key)
            if cached is not None:
                ct, data, is_svg = cached
                await self._send_response(
                    writer, 200, "OK", b"" if head_only else data, ct,
                    csp=SVG_CSP if is_svg else "default-src 'none'",
                    extra_headers={"Cache-Control": "public, max-age=600"},
                )
                return
            try:
                for attempt in range(2):
                    try:
                        resp = await self.client.fetch(
                            url,
                            # Never request a format the phone cannot show if we pass it through.
                            accept=", ".join(
                                [t for t in ("image/avif", "image/webp") if t in acc_low]
                                + ["image/jpeg", "image/png", "image/*;q=0.8", "*/*;q=0.5"]
                            ),
                            accept_encoding="gzip, deflate",
                            max_bytes=MAX_IMAGE_BYTES,
                            timeout=FETCH_TIMEOUT,
                        )
                    except FetchError as exc:
                        if attempt or exc.status != 502:
                            raise
                        continue  # one retry for a dropped connection
                    # Image hosts such as Wikimedia limit bursts and say how long to wait.
                    wait = resp.headers.get("retry-after", "")
                    if attempt or resp.status not in (429, 503) or not wait.isdigit() or int(wait) > MAX_RETRY_AFTER:
                        break
                    await asyncio.sleep(int(wait))
            except BlockedUrlError:
                await self._send_response(writer, 403, "Forbidden", b"Blocked URL", "text/plain")
                return
            except FetchError as exc:
                await self._send_response(writer, exc.status, "Bad Gateway", b"Image fetch failed", "text/plain")
                return

            if resp.status >= 400 or not resp.body:
                await self._send_response(writer, 502, "Bad Gateway", b"Upstream image error", "text/plain")
                return

            ct, out_bytes, is_svg = await transcode_image(
                resp.body, resp.headers.get("content-type", ""), mode, accept_header, caps
            )
            self.image_cache.put(cache_key, ct, out_bytes, is_svg=is_svg)

        await self._send_response(
            writer, 200, "OK", b"" if head_only else out_bytes, ct,
            csp=SVG_CSP if is_svg else "default-src 'none'",
            extra_headers={"Cache-Control": "public, max-age=600"},
        )

    async def _handle_player(self, writer: asyncio.StreamWriter, qs: Dict[str, List[str]], mode: str) -> None:
        url = (qs.get("u", [""])[0]).strip()
        try:
            validate_url(url)
        except BlockedUrlError as exc:
            await self._send_response(
                writer, 403, "Forbidden",
                _render_error_html("Blocked URL", str(exc)),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return
        ss = _parse_ss(qs)
        body = _render_player_html(url, mode, self.caps or ToolCapabilities(), ss=ss)
        await self._send_response(writer, 200, "OK", body, "text/html; charset=utf-8", csp=HTML_CSP)

    async def _resolve_ytdlp(self, url: str) -> Optional[str]:
        caps = self.caps or ToolCapabilities()
        if not caps.ytdlp:
            return None
        proc = await asyncio.create_subprocess_exec(
            caps.ytdlp, "--no-playlist", "-f", "best[height<=720]/best", "-g", "--", url,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15.0)
            if proc.returncode == 0 and stdout:
                line = stdout.decode("utf-8", errors="replace").strip().splitlines()[0].strip()
                validate_url(line)
                return line
        except Exception:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return None

    async def _handle_video(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        qs: Dict[str, List[str]],
        mode: str,
        accept_header: str,
    ) -> None:
        url = (qs.get("u", [""])[0]).strip()
        caps = self.caps or ToolCapabilities()
        if not caps.ffmpeg or not caps.h264_encoder:
            await self._send_response(
                writer, 503, "Service Unavailable",
                _render_error_html("Transcoder Unavailable", "No working ffmpeg video encoder found on this PC.", url),
                "text/html; charset=utf-8", csp=HTML_CSP,
            )
            return

        try:
            validate_url(url)
        except BlockedUrlError as exc:
            await self._send_response(writer, 403, "Forbidden", str(exc).encode("utf-8"), "text/plain")
            return

        codec_req = qs.get("codec", ["auto"])[0].lower()
        if codec_req == "av1" or (codec_req == "auto" and "av01" in accept_header.lower()):
            codec = "av1" if caps.av1_encoder else "h264"
        else:
            codec = "h264"

        ss = _parse_ss(qs)

        if self._vid_sem.locked():
            await self._send_response(
                writer, 503, "Service Unavailable",
                b"Too many simultaneous video transcode jobs", "text/plain",
            )
            return

        async with self._vid_sem:
            try:
                stream = await self.client.open_stream(
                    url, accept="*/*", accept_encoding="identity", timeout=MEDIA_TIMEOUT
                )
            except BlockedUrlError as exc:
                await self._send_response(writer, 403, "Forbidden", str(exc).encode("utf-8"), "text/plain")
                return
            except FetchError as exc:
                await self._send_response(writer, exc.status, "Bad Gateway", str(exc).encode("utf-8"), "text/plain")
                return

            ct = stream.headers.get("content-type", "").lower()
            final_url = stream.url
            path_low = urllib.parse.urlsplit(final_url).path.lower()
            if stream.status >= 400:
                stream.close()
                await self._send_response(writer, 502, "Bad Gateway", b"Upstream media returned error", "text/plain")
                return

            # If this is an HTML video page (e.g. YouTube), try yt-dlp if installed.
            if "text/html" in ct:
                stream.close()
                resolved = await self._resolve_ytdlp(final_url)
                if not resolved:
                    msg = (
                        "Direct media stream not found at URL; yt-dlp is not installed on this PC."
                        if not caps.ytdlp else "yt-dlp could not resolve a playable stream."
                    )
                    await self._send_response(
                        writer, 415, "Unsupported Media Type",
                        _render_error_html("Unsupported Video Page", msg, final_url),
                        "text/html; charset=utf-8", csp=HTML_CSP,
                    )
                    return
                try:
                    stream = await self.client.open_stream(
                        resolved, accept="*/*", accept_encoding="identity", timeout=MEDIA_TIMEOUT
                    )
                    ct = stream.headers.get("content-type", "").lower()
                    final_url = stream.url
                    path_low = urllib.parse.urlsplit(final_url).path.lower()
                except (BlockedUrlError, FetchError) as exc:
                    status = 403 if isinstance(exc, BlockedUrlError) else exc.status
                    await self._send_response(writer, status, "Error", str(exc).encode("utf-8"), "text/plain")
                    return

            # HLS playlist (.m3u8) — fetched segment by segment through GuardedHttpClient.
            if "mpegurl" in ct or path_low.endswith(".m3u8"):
                playlist_bytes = bytearray()
                try:
                    async for ch in stream.iter_chunks(decode_compression=True, max_bytes=MAX_MANIFEST_BYTES):
                        playlist_bytes += ch
                finally:
                    stream.close()
                try:
                    await self._stream_hls(
                        reader, writer, final_url, playlist_bytes.decode("utf-8", errors="replace"),
                        mode=mode, codec=codec, ss=ss,
                    )
                except DrmUnsupportedError as exc:
                    await self._send_response(writer, 403, "Forbidden", str(exc).encode("utf-8"), "text/plain")
                except (BlockedUrlError, FetchError) as exc:
                    status = 403 if isinstance(exc, BlockedUrlError) else exc.status
                    await self._send_response(writer, status, "Error", str(exc).encode("utf-8"), "text/plain")
                return

            # Simple DASH MPD manifest (.mpd).
            if "dash+xml" in ct or path_low.endswith(".mpd"):
                mpd_bytes = bytearray()
                try:
                    async for ch in stream.iter_chunks(decode_compression=True, max_bytes=MAX_MANIFEST_BYTES):
                        mpd_bytes += ch
                finally:
                    stream.close()
                try:
                    media_url = _parse_dash_manifest(mpd_bytes.decode("utf-8", errors="replace"), final_url)
                    stream = await self.client.open_stream(
                        media_url, accept="*/*", accept_encoding="identity", timeout=MEDIA_TIMEOUT
                    )
                    ct = stream.headers.get("content-type", "").lower()
                    final_url = stream.url
                except DrmUnsupportedError as exc:
                    await self._send_response(writer, 403, "Forbidden", str(exc).encode("utf-8"), "text/plain")
                    return
                except (BlockedUrlError, FetchError) as exc:
                    status = 403 if isinstance(exc, BlockedUrlError) else exc.status
                    await self._send_response(writer, status, "Error", str(exc).encode("utf-8"), "text/plain")
                    return

            audio_only = ct.startswith("audio/")
            await self._stream_direct_or_fallback(
                reader, writer, stream, final_url, mode=mode, codec=codec, audio_only=audio_only, ss=ss
            )

    async def _stream_hls(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        playlist_url: str,
        playlist_text: str,
        *,
        mode: str,
        codec: str,
        ss: float,
    ) -> None:
        target_h = 360 if mode == "low" else 480
        cur_url, cur_text = playlist_url, playlist_text
        if "#EXT-X-STREAM-INF:" in cur_text:
            variant = _parse_hls_master(cur_text, cur_url, target_h)
            if not variant:
                raise FetchError("Empty HLS master playlist")
            resp = await self.client.fetch(variant, max_bytes=MAX_MANIFEST_BYTES, timeout=MEDIA_TIMEOUT)
            cur_url = resp.url
            cur_text = resp.body.decode("utf-8", errors="replace")

        init_url, segments = _parse_hls_media(cur_text, cur_url)
        if not segments:
            raise FetchError("HLS playlist contains no media segments")

        # Skip whole segments prior to ss, pass remaining fractional offset to ffmpeg.
        elapsed = 0.0
        start_idx = 0
        for idx, (dur, _u) in enumerate(segments):
            if dur > 0 and elapsed + dur <= ss:
                elapsed += dur
                start_idx = idx + 1
            else:
                break
        rem_ss = max(0.0, ss - elapsed)
        selected = segments[start_idx:]

        async def feed_hls(stdin: asyncio.StreamWriter) -> None:
            try:
                if init_url:
                    init_resp = await self.client.fetch(
                        init_url, accept_encoding="identity", max_bytes=MAX_IMAGE_BYTES, timeout=MEDIA_TIMEOUT
                    )
                    stdin.write(init_resp.body)
                    await stdin.drain()
                for _dur, seg_url in selected:
                    seg_stream = await self.client.open_stream(
                        seg_url, accept_encoding="identity", timeout=MEDIA_TIMEOUT
                    )
                    try:
                        async for ch in seg_stream.iter_chunks(decode_compression=False, max_bytes=MAX_IMAGE_BYTES):
                            stdin.write(ch)
                            await stdin.drain()
                    finally:
                        seg_stream.close()
            except (BlockedUrlError, FetchError, OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    stdin.close()
                except Exception:
                    pass

        argv = _ffmpeg_video_args(
            self.caps or ToolCapabilities(),
            mode=mode, codec=codec, audio_only=False, ss=rem_ss,
            input_spec="pipe:0", protocol_whitelist="pipe",
        )
        await self._run_streaming_ffmpeg(reader, writer, argv, feed_hls, content_type="video/mp4")

    async def _stream_direct_or_fallback(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        stream: GuardedStream,
        final_url: str,
        *,
        mode: str,
        codec: str,
        audio_only: bool,
        ss: float,
    ) -> None:
        async def feed_direct(stdin: asyncio.StreamWriter) -> None:
            try:
                async for ch in stream.iter_chunks(decode_compression=False):
                    stdin.write(ch)
                    await stdin.drain()
            except (FetchError, OSError, asyncio.CancelledError):
                pass
            finally:
                stream.close()
                try:
                    stdin.close()
                except Exception:
                    pass

        argv = _ffmpeg_video_args(
            self.caps or ToolCapabilities(),
            mode=mode, codec=codec, audio_only=audio_only, ss=ss,
            input_spec="pipe:0", protocol_whitelist="pipe",
        )
        content_type = "audio/mp4" if audio_only else "video/mp4"
        sent_any = await self._run_streaming_ffmpeg(
            reader, writer, argv, feed_direct, content_type=content_type, send_error_on_empty=False
        )
        if sent_any or reader.at_eof() or writer.is_closing():
            return

        # Fallback for non-faststart MP4s (moov atom at EOF): download via GuardedHttpClient
        # to a server-owned temp file (<= 64 MB) and transcode from that file.
        with tempfile.TemporaryDirectory(prefix="easypan-vid-") as td:
            tmp_path = os.path.join(td, "input.bin")
            try:
                s2 = await self.client.open_stream(
                    final_url, accept="*/*", accept_encoding="identity", timeout=MEDIA_TIMEOUT
                )
                if int(s2.headers.get("content-length", "0") or 0) > MAX_TEMP_VIDEO_BYTES:
                    s2.close()
                    raise FetchError(
                        "This file keeps its index at the end and is over 64 MB, so it cannot be streamed", status=413
                    )
                total = 0
                with open(tmp_path, "wb") as fh:
                    async for ch in s2.iter_chunks(decode_compression=False, max_bytes=MAX_TEMP_VIDEO_BYTES):
                        fh.write(ch)
                        total += len(ch)
                if total == 0:
                    raise FetchError("Empty media response")
            except (BlockedUrlError, FetchError) as exc:
                status = 403 if isinstance(exc, BlockedUrlError) else exc.status
                await self._send_response(writer, status, "Error", str(exc).encode("utf-8"), "text/plain")
                return

            argv2 = _ffmpeg_video_args(
                self.caps or ToolCapabilities(),
                mode=mode, codec=codec, audio_only=audio_only, ss=ss,
                input_spec=tmp_path, protocol_whitelist="file,pipe",
            )
            await self._run_streaming_ffmpeg(
                reader, writer, argv2, None, content_type=content_type, send_error_on_empty=True
            )

    async def _run_streaming_ffmpeg(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        argv: Sequence[str],
        feeder: Optional[Callable[[asyncio.StreamWriter], Awaitable[None]]],
        *,
        content_type: str,
        send_error_on_empty: bool = True,
    ) -> bool:
        """Stream ffmpeg stdout as chunked HTTP/1.1; kill ffmpeg immediately on client disconnect."""
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if feeder is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        self.active_ffmpeg_procs.add(proc)
        feed_task: Optional[asyncio.Task] = None
        if feeder is not None and proc.stdin is not None:
            feed_task = asyncio.create_task(feeder(proc.stdin))

        async def watch_client_eof() -> None:
            try:
                while True:
                    d = await reader.read(64)
                    if not d:
                        return
            except Exception:
                return

        eof_task = asyncio.create_task(watch_client_eof())
        headers_sent = False
        try:
            assert proc.stdout is not None
            while True:
                read_task = asyncio.create_task(proc.stdout.read(16384))
                done, _ = await asyncio.wait(
                    {read_task, eof_task}, return_when=asyncio.FIRST_COMPLETED
                )
                if eof_task in done:
                    read_task.cancel()
                    try:
                        await read_task
                    except BaseException:
                        pass
                    return headers_sent
                chunk = read_task.result()
                if not chunk:
                    break
                if not headers_sent:
                    hdr = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: {content_type}\r\n"
                        f"Transfer-Encoding: chunked\r\n"
                        f"Accept-Ranges: none\r\n"
                        f"X-Content-Type-Options: nosniff\r\n"
                        f"Referrer-Policy: no-referrer\r\n"
                        f"Content-Security-Policy: default-src 'none'\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("latin-1")
                    writer.write(hdr)
                    headers_sent = True
                writer.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                await writer.drain()
            if headers_sent:
                writer.write(b"0\r\n\r\n")
                await writer.drain()
                return True
            if send_error_on_empty:
                await self._send_response(
                    writer, 502, "Bad Gateway", b"ffmpeg failed to transcode media", "text/plain"
                )
            return False
        except OSError:
            return headers_sent
        finally:
            if not eof_task.done():
                eof_task.cancel()
            if feed_task is not None and not feed_task.done():
                feed_task.cancel()
            if proc.returncode is None:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                pass
            self.active_ffmpeg_procs.discard(proc)
            for t in (eof_task, feed_task):
                if t is not None:
                    try:
                        await t
                    except BaseException:
                        pass
