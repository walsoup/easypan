#!/usr/bin/env python3
"""
EasyPan Server — Split-TCP, Priority-Mux, Racing-DNS Bluetooth Reverse-Tethering Daemon.

Linux registers a custom RFCOMM profile via BlueZ D-Bus. Windows binds Winsock
RFCOMM channel 22 and publishes the same SDP UUID. Both serve the Android
VpnService app over one low-latency RFCOMM stream.

Smart tricks over kernel BNEP PAN:
  1. Split-TCP (PEP): terminates TCP on the phone, opens real BBR sockets on the laptop.
     Zero TCP headers/ACKs/3-way-handshakes over Bluetooth; Wi-Fi loss is recovered locally.
  2. 3-Tier Priority Scheduler: DNS, control, and <=512B interactive packets (WhatsApp/chat/TLS)
     always preempt bulk downloads. Zero bufferbloat with bulk backpressure.
  3. Racing Local DNS Cache: LRU cache (0ms hit) + parallel 1.1.1.1 & 8.8.8.8 race on miss
     so 15-30% upstream packet loss never stalls DNS.
  4. Selective zlib compression: compresses text/JSON/HTTP payloads >256B when it saves >15%,
     skips already-compressed/encrypted TLS/media with zero overhead.
  5. On Linux, keep the HCI link policy at RSWITCH (no sniff) for the session.
     Windows leaves link policy to the OS Bluetooth stack.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import concurrent.futures
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from typing import Dict, Optional, Tuple

from app_saver import AppSaver

# Protocol constants
EASYPAN_UUID = "e7a4b210-4c9d-4e3a-9f12-70616e323030"
EASYPAN_PROFILE_PATH = "/org/easypan/profile"
EASYPAN_RFCOMM_CHANNEL = 22

HEADER_FMT = "!BB4sH"  # Unused placeholder; real header is !BBIH (8 bytes)
FRAME_HDR = struct.Struct("!BBIH")  # type(1), flags(1), stream_id(4), length(2)

TYPE_TCP_OPEN = 0x01
TYPE_TCP_DATA = 0x02
TYPE_TCP_CLOSE = 0x03
TYPE_TCP_RESET = 0x04
TYPE_TCP_ACK_WIN = 0x05
TYPE_UDP_DATA = 0x10
TYPE_DNS_REQ = 0x20
TYPE_DNS_RESP = 0x21
TYPE_PING = 0x30
TYPE_PONG = 0x31
TYPE_HELLO = 0x40  # Peer capabilities. Phone sends first; server replies only if phone sent one.
TYPE_BENCH_START = 0x60  # Raw Bluetooth link benchmark control (used by bt_link_bench.py)
TYPE_BENCH_DATA = 0x61   # Raw incompressible benchmark payload (bypasses TUN/TCP/compression)
TYPE_BENCH_DONE = 0x62   # Raw benchmark completion + peer-side byte/time report

CAP_CREDIT = 0x01          # Phone reports consumed bytes with TYPE_TCP_ACK_WIN
CAP_STREAM_DEFLATE = 0x02  # Per-stream persistent raw deflate with sync flush
CAP_APP_SAVER = 0x20       # Phone wants video servers held to a budget. Sent again on every flip.
CAP_RAW_BENCH = 0x40       # Phone can run the raw link benchmark (TYPE_BENCH_*)
SERVER_CAPS = CAP_CREDIT | CAP_STREAM_DEFLATE | CAP_APP_SAVER

FLAG_ZLIB = 0x01
FLAG_PRIORITY = 0x02
FLAG_STREAM_DEFLATE = 0x04

# Tuning
# Android negotiates 990-byte RFCOMM frames (BTA_JV_DEF_RFC_MTU), each of which
# rides in one 3-DH5 packet. Writes that are not a multiple of this end in a
# mostly empty packet that costs nearly the same airtime.
RFCOMM_MTU = 990
BATCH_BYTES = 7 * RFCOMM_MTU  # ~26ms of air, the longest an urgent frame waits here
MAX_TCP_CHUNK = 8192
COMPRESS_CHUNK = 32768        # Compressible data is read and packed in bigger pieces
MAX_FRAME_PAYLOAD = 65535     # Hard uint16 length ceiling in FRAME_HDR
MAX_DECOMPRESSED_FRAME = 1_048_576  # Guard against corrupt/malicious expansion
STREAM_WINDOW = 524288        # Unread bytes per stream; the phone resets a stream at 1MB
UDP_QUEUE_BYTES = 49152       # ~190ms of air. Dropping beyond it tells senders to slow down
BULK_QUEUE_HIGH_WATER = 20    # Pause bulk socket readers when >=20 chunks (~160KB) queued
BULK_QUEUE_LOW_WATER = 8      # Resume bulk socket readers when <=8 chunks queued
COMPRESS_MIN_BYTES = 256
STREAM_COMPRESS_MIN_BYTES = 32
MAX_STREAM_ENCODERS = 64      # Caps persistent deflate memory across many concurrent streams
MAX_STREAM_DECODERS = 128
MAX_ENCODER_STATE_ENTRIES = 4096
_SYNC_FLUSH_TRAILER = b"\x00\x00\xff\xff"
DNS_UPSTREAMS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
DNS_CACHE_MAX = 4096
TURBO_VIRTUAL_IP = "10.200.0.1"
TURBO_HTTP_PORT = 80
UDP_IDLE_TIMEOUT = 60.0
TCP_CONNECT_TIMEOUT = 10.0
TCP_CONNECT_ATTEMPTS = 6       # Fresh sockets tried per connection, all within the timeout
TCP_CONNECT_STAGGER = 0.3      # Seconds without an answer before trying another one
SESSION_IDLE_TIMEOUT = 30.0  # Phone PINGs every <=5s; silence longer = half-dead link
WRITER_SEND_TIMEOUT = 20.0  # Phone stopped draining RFCOMM; kill session so it reconnects


def log(msg: str) -> None:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [EasyPan] {msg}", flush=True)


def _bluetooth_adapters() -> list:
    """Local hci adapters (hci0 vs hci1 varies by machine/boot)."""
    try:
        names = sorted(os.listdir("/sys/class/bluetooth"))
        hcis = [n for n in names if n.startswith("hci")]
        if hcis:
            return hcis
    except OSError:
        pass
    return ["hci0", "hci1"]


def _uses_blocking_bluetooth(sock: socket.socket) -> bool:
    """Windows RFCOMM sockets reject IOCP (AcceptEx / WSARecv)."""
    return sys.platform == "win32" and sock.family == getattr(socket, "AF_BLUETOOTH", -1)


def _windows_keepalive_vals(sock: socket.socket) -> None:
    """SIO_KEEPALIVE_VALS. asyncio's TransportSocket has setsockopt but no ioctl."""
    import ctypes
    from ctypes import wintypes

    ioctl = getattr(sock, "ioctl", None)
    if ioctl is not None:
        ioctl(socket.SIO_KEEPALIVE_VALS, (1, 60_000, 10_000))
        return
    class TcpKeepalive(ctypes.Structure):
        _fields_ = [
            ("onoff", wintypes.ULONG),
            ("keepalivetime", wintypes.ULONG),
            ("keepaliveinterval", wintypes.ULONG),
        ]
    values = TcpKeepalive(1, 60_000, 10_000)
    returned = wintypes.DWORD(0)
    ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)
    ws2.WSAIoctl.argtypes = [
        ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    ws2.WSAIoctl.restype = ctypes.c_int
    handle = sock.fileno()
    if handle < 0:
        handle += 1 << (ctypes.sizeof(ctypes.c_void_p) * 8)
    if ws2.WSAIoctl(
        handle, socket.SIO_KEEPALIVE_VALS, ctypes.byref(values), ctypes.sizeof(values),
        None, 0, ctypes.byref(returned), None, None,
    ) != 0:
        raise ctypes.WinError(ctypes.get_last_error())


def configure_tcp_keepalive(sock: socket.socket) -> None:
    """60s idle probes so a NAT timeout becomes a close instead of a black hole."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if sys.platform == "win32":
            # onoff, idle milliseconds, interval milliseconds.
            _windows_keepalive_vals(sock)
        else:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 6)
    except (OSError, AttributeError):
        pass


def disable_sniff_for_peer(mac: Optional[str] = None) -> None:
    """Keep Bluetooth ACL responsive without sniff-mode 1.2s wakeup delays."""
    if sys.platform == "win32":
        return
    for hci in _bluetooth_adapters():
        try:
            subprocess.run(["hciconfig", hci, "lp", "RSWITCH"], capture_output=True, timeout=2)
        except Exception:
            pass
    if mac:
        try:
            subprocess.run(["hcitool", "lp", mac, "RSWITCH"], capture_output=True, timeout=2)
        except Exception:
            pass


def extract_dns_key(query: bytes) -> Optional[Tuple[bytes, int, int]]:
    """Extract (qname_lower, qtype, qclass) from a standard DNS query for caching."""
    if len(query) < 12:
        return None
    qdcount = struct.unpack("!H", query[4:6])[0]
    if qdcount != 1:
        return None
    pos = 12
    labels = []
    while pos < len(query):
        length = query[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            return None
        pos += 1
        if pos + length > len(query):
            return None
        labels.append(query[pos : pos + length].lower())
        pos += length
    if pos + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[pos : pos + 4])
    return (b".".join(labels), qtype, qclass)


def build_dns_servfail(query: bytes) -> Optional[bytes]:
    """Build a SERVFAIL response so the phone's resolver fails fast instead of hanging."""
    if len(query) < 12:
        return None
    hdr = bytearray(query[:12])
    hdr[2] |= 0x80  # QR=1 (response)
    hdr[3] = 0x80 | 0x02  # RA=1, rcode=SERVFAIL
    hdr[6:12] = b"\x00" * 6  # ANCOUNT/NSCOUNT/ARCOUNT = 0
    qdcount = struct.unpack("!H", query[4:6])[0]
    if qdcount != 1:
        hdr[4:6] = b"\x00\x00"
        return bytes(hdr)
    # Walk the question (labels + QTYPE/QCLASS) so no stale records trail the header.
    pos = 12
    while pos < len(query):
        length = query[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0:
            return bytes(hdr)
        pos += length
    pos += 4
    if pos > len(query):
        return bytes(hdr)
    return bytes(hdr) + query[12:pos]


def extract_dns_min_ttl(resp: bytes) -> int:
    """Roughly bound cache TTL between 30s and 600s without brittle full-packet parsing."""
    if len(resp) < 12:
        return 0
    rcode = resp[3] & 0x0F
    if rcode != 0:
        return 15  # Short negative cache
    ancount = struct.unpack("!H", resp[6:8])[0]
    if ancount == 0:
        return 30
    return 180


class RacingDnsResolver:
    """In-memory LRU DNS cache + parallel upstream racing (1.1.1.1 + 8.8.8.8)."""

    def __init__(self) -> None:
        self._cache: collections.OrderedDict[Tuple[bytes, int, int], Tuple[float, bytes]] = collections.OrderedDict()
        self.hits = 0
        self.misses = 0

    async def resolve(self, query: bytes) -> Optional[bytes]:
        if len(query) < 12:
            return None
        txid = query[:2]
        key = extract_dns_key(query)
        now = time.monotonic()

        if key is not None:
            cached = self._cache.get(key)
            if cached is not None:
                exp, body = cached
                if exp > now:
                    self._cache.move_to_end(key)
                    self.hits += 1
                    return txid + body[2:]
                else:
                    del self._cache[key]

        self.misses += 1
        resp = await self._race_upstreams(query)
        if resp and key is not None:
            ttl = extract_dns_min_ttl(resp)
            if ttl > 0:
                self._cache[key] = (now + ttl, resp)
                self._cache.move_to_end(key)
                while len(self._cache) > DNS_CACHE_MAX:
                    self._cache.popitem(last=False)
        return resp

    async def _query_one(self, server: str, query: bytes, timeout: float = 2.0) -> Optional[bytes]:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.connect((server, 53))
            await loop.sock_sendall(sock, query)
            return await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=timeout)
        except Exception:
            return None
        finally:
            sock.close()

    async def _race_upstreams(self, query: bytes) -> Optional[bytes]:
        # Wave 1: Race 1.1.1.1 and 8.8.8.8 simultaneously (beats upstream packet loss!)
        tasks = [asyncio.create_task(self._query_one(s, query, 1.8)) for s in DNS_UPSTREAMS[:2]]
        try:
            for coro in asyncio.as_completed(tasks):
                res = await coro
                if res and len(res) >= 12:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    return res
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()

        # Wave 2 fallback: retry all upstreams once
        tasks2 = [asyncio.create_task(self._query_one(s, query, 2.5)) for s in DNS_UPSTREAMS]
        try:
            for coro in asyncio.as_completed(tasks2):
                res = await coro
                if res and len(res) >= 12:
                    for t in tasks2:
                        if not t.done():
                            t.cancel()
                    return res
        finally:
            for t in tasks2:
                if not t.done():
                    t.cancel()
        return None


class StreamCorruptError(Exception):
    """Raised when a compressed frame cannot be decoded cleanly."""

    def __init__(self, stream_id: int, message: str) -> None:
        super().__init__(message)
        self.stream_id = stream_id


def is_tls_record(data: bytes) -> bool:
    """True for TLS Handshake (0x16) or Application Data (0x17) record headers."""
    return len(data) >= 5 and data[0] in (0x16, 0x17) and data[1] == 0x03 and data[2] <= 0x04


def has_compressed_magic(data: bytes) -> bool:
    """True for common already-compressed archive/media headers."""
    n = len(data)
    if n < 4:
        return False
    b0, b1 = data[0], data[1]
    if b0 == 0x1F and b1 == 0x8B:  # gzip
        return True
    if b0 == 0xFF and b1 == 0xD8 and data[2] == 0xFF:  # JPEG
        return True
    if data[:4] in (b"\x89PNG", b"PK\x03\x04", b"\x28\xb5\x2f\xfd", b"OggS"):
        return True
    if data[:3] == b"BZh" or (n >= 6 and data[:6] == b"\xfd7zXZ\x00"):
        return True
    if n >= 8 and data[4:8] == b"ftyp":  # MP4/MOV/HEIF/AVIF
        return True
    if n >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True
    return False


def looks_incompressible(data: bytes) -> bool:
    """Cheap pre-filter to skip TLS, compressed media, and high-entropy data without touching zlib."""
    n = len(data)
    if n < STREAM_COMPRESS_MIN_BYTES:
        return True
    if is_tls_record(data) or has_compressed_magic(data):
        return True
    if n <= 256:
        sample = data
    else:
        q = n // 4
        sample = data[q : q + 64] + data[2 * q : 2 * q + 64] + data[3 * q : 3 * q + 64] + data[n - 64 : n]
    s = len(sample)
    high = sum(1 for b in sample if b >= 0x80 or (b < 0x20 and b not in (9, 10, 13)))
    if high * 4 < s:
        return False
    uniq = len(set(sample))
    thresh = int(256 * (1.0 - (255.0 / 256.0) ** s) * 0.80)
    return uniq >= thresh


class _StreamEncoderState:
    __slots__ = ("deflater", "bypass_permanent", "skip_remaining", "skip_backoff")

    def __init__(self) -> None:
        self.deflater = None
        self.bypass_permanent = False
        self.skip_remaining = 0
        self.skip_backoff = 0


class StreamDeflaterPool:
    """Per-stream persistent raw-deflate encoders with bounded memory and cheap incompressible bypass."""

    def __init__(self, max_encoders: int = MAX_STREAM_ENCODERS) -> None:
        self._max_encoders = max_encoders
        self._states: collections.OrderedDict[int, _StreamEncoderState] = collections.OrderedDict()
        self._active_deflaters = 0

    @property
    def active_count(self) -> int:
        return self._active_deflaters

    def _get_or_create_state(self, stream_id: int) -> _StreamEncoderState:
        state = self._states.get(stream_id)
        if state is not None:
            self._states.move_to_end(stream_id)
            return state
        if len(self._states) >= MAX_ENCODER_STATE_ENTRIES:
            for old_id, old_state in list(self._states.items()):
                if old_state.deflater is None:
                    del self._states[old_id]
                    if len(self._states) < MAX_ENCODER_STATE_ENTRIES:
                        break
        state = _StreamEncoderState()
        self._states[stream_id] = state
        return state

    def encode(self, stream_id: int, data: bytes) -> Optional[Tuple[bytes, int]]:
        """Encode one chunk (<= COMPRESS_CHUNK). Returns (wire_payload, flag) or None for raw."""
        n = len(data)
        if n < STREAM_COMPRESS_MIN_BYTES or n > COMPRESS_CHUNK:
            return None

        state = self._get_or_create_state(stream_id)
        if is_tls_record(data):
            state.bypass_permanent = True
            if state.deflater is not None:
                state.deflater = None
                self._active_deflaters -= 1
            return None
        if state.bypass_permanent:
            return None
        if state.skip_remaining > 0:
            state.skip_remaining -= 1
            return None
        if has_compressed_magic(data) or looks_incompressible(data):
            return None

        if state.deflater is None:
            if self._active_deflaters >= self._max_encoders:
                # Cap reached: fall back to stateless per-frame zlib (0 persistent memory).
                if n >= COMPRESS_MIN_BYTES:
                    comp = PriorityFrameWriter.compress(data)
                    if comp is not None and len(comp) <= MAX_FRAME_PAYLOAD:
                        return comp, FLAG_ZLIB
                return None
            fresh = zlib.compressobj(6, zlib.DEFLATED, -15, memLevel=7)
            out = fresh.compress(data) + fresh.flush(zlib.Z_SYNC_FLUSH)
            if out.endswith(_SYNC_FLUSH_TRAILER):
                out = out[:-4]
            if not out or len(out) > MAX_FRAME_PAYLOAD:
                return None
            # Reject a first chunk that expands; decoder never saw this stream yet, so sending raw stays in sync.
            if (n >= COMPRESS_MIN_BYTES and len(out) >= n) or (n < COMPRESS_MIN_BYTES and len(out) >= n + 8):
                state.skip_backoff = min(max(state.skip_backoff * 2, 4), 64)
                state.skip_remaining = state.skip_backoff
                return None
            state.deflater = fresh
            self._active_deflaters += 1
            state.skip_backoff = 0
            return out, FLAG_STREAM_DEFLATE

        # Existing deflater: state is mutated, so this chunk MUST be sent with FLAG_STREAM_DEFLATE.
        out = state.deflater.compress(data) + state.deflater.flush(zlib.Z_SYNC_FLUSH)
        if out.endswith(_SYNC_FLUSH_TRAILER):
            out = out[:-4]
        if not out or len(out) > MAX_FRAME_PAYLOAD:
            state.deflater = None
            self._active_deflaters -= 1
            state.bypass_permanent = True
            return None
        if n >= COMPRESS_MIN_BYTES and len(out) >= n:
            state.skip_backoff = min(max(state.skip_backoff * 2, 4), 64)
            state.skip_remaining = state.skip_backoff
        elif len(out) * 10 < n * 9:
            state.skip_backoff = 0
        return out, FLAG_STREAM_DEFLATE

    def drop(self, stream_id: int) -> None:
        state = self._states.pop(stream_id, None)
        if state is not None and state.deflater is not None:
            state.deflater = None
            self._active_deflaters -= 1

    def close(self) -> None:
        for state in self._states.values():
            state.deflater = None
        self._states.clear()
        self._active_deflaters = 0


class StreamInflaterPool:
    """Per-stream persistent raw-deflate decoders with bounded memory and corruption detection."""

    def __init__(self, max_decoders: int = MAX_STREAM_DECODERS) -> None:
        self._max_decoders = max_decoders
        self._inflaters: Dict[int, object] = {}

    @property
    def active_count(self) -> int:
        return len(self._inflaters)

    def decompress(self, stream_id: int, payload: bytes) -> bytes:
        if not payload:
            self.drop(stream_id)
            raise StreamCorruptError(stream_id, "empty stream deflate payload")
        dec = self._inflaters.get(stream_id)
        if dec is None:
            if len(self._inflaters) >= self._max_decoders:
                raise StreamCorruptError(stream_id, "too many active stream decoders")
            dec = zlib.decompressobj(-15)
            self._inflaters[stream_id] = dec
        try:
            out = dec.decompress(payload + _SYNC_FLUSH_TRAILER, MAX_DECOMPRESSED_FRAME + 1)
            if len(out) > MAX_DECOMPRESSED_FRAME:
                raise StreamCorruptError(stream_id, "decompressed frame exceeds limit")
            if dec.unconsumed_tail or dec.eof or dec.unused_data:
                raise StreamCorruptError(stream_id, "malformed stream deflate block")
            return out
        except StreamCorruptError:
            self.drop(stream_id)
            raise
        except zlib.error as exc:
            self.drop(stream_id)
            raise StreamCorruptError(stream_id, f"stream inflate failed: {exc}") from exc

    def drop(self, stream_id: int) -> None:
        self._inflaters.pop(stream_id, None)

    def close(self) -> None:
        self._inflaters.clear()


def _decompress_legacy_zlib(stream_id: int, payload: bytes) -> bytes:
    """Decode one standalone FLAG_ZLIB frame with size cap and strict corruption errors."""
    try:
        dec = zlib.decompressobj()
        out = dec.decompress(payload, MAX_DECOMPRESSED_FRAME + 1)
        if len(out) > MAX_DECOMPRESSED_FRAME or dec.unconsumed_tail:
            raise StreamCorruptError(stream_id, "legacy zlib frame exceeds limit")
        tail = dec.flush()
        if len(out) + len(tail) > MAX_DECOMPRESSED_FRAME:
            raise StreamCorruptError(stream_id, "legacy zlib frame exceeds limit")
        if not dec.eof:
            raise StreamCorruptError(stream_id, "truncated legacy zlib frame")
        return out + tail
    except StreamCorruptError:
        raise
    except zlib.error as exc:
        raise StreamCorruptError(stream_id, f"legacy zlib inflate failed: {exc}") from exc


async def open_connection_staggered(
    host: str, port: int
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect, trying a fresh socket whenever the earlier ones get no answer.

    Some networks drop every packet of a random share of connections. The system
    retries from the same source port, so it stays dropped; a new port often works.
    The caller sets the overall timeout.
    """
    pending: set[asyncio.Task] = set()
    started = 0
    error: BaseException = TimeoutError()
    winner: Optional[asyncio.Task] = None
    try:
        while winner is None:
            if started < TCP_CONNECT_ATTEMPTS:
                pending.add(asyncio.create_task(asyncio.open_connection(host, port)))
                started += 1
            elif not pending:
                raise error
            done, pending = await asyncio.wait(
                pending,
                timeout=TCP_CONNECT_STAGGER if started < TCP_CONNECT_ATTEMPTS else None,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in done:
                if task.exception() is None:
                    if winner is None:
                        winner = task
                    else:
                        task.result()[1].close()
                elif isinstance(task.exception(), ConnectionRefusedError):
                    error = task.exception()
                    started = TCP_CONNECT_ATTEMPTS  # A real answer: do not ask again.
                else:
                    error = task.exception()
        return winner.result()
    finally:
        for task in pending:
            task.add_done_callback(_close_late_connection)
            task.cancel()


def _close_late_connection(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is None:
        task.result()[1].close()


class PriorityFrameWriter:
    """3-tier priority frame scheduler with bulk backpressure over a single RFCOMM fd."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        rfcomm_mtu: int = RFCOMM_MTU,
        batch_mtus: Optional[int] = None,
    ) -> None:
        self.sock = sock
        self.rfcomm_mtu = max(23, int(rfcomm_mtu or RFCOMM_MTU))
        self.batch_bytes = (
            max(1, int(batch_mtus)) * self.rfcomm_mtu
            if batch_mtus is not None
            else (7 * self.rfcomm_mtu if self.rfcomm_mtu != RFCOMM_MTU else BATCH_BYTES)
        )
        self.queues: Tuple[collections.deque, collections.deque, collections.deque] = (
            collections.deque(),
            collections.deque(),
            collections.deque(),
        )
        self.has_data = asyncio.Event()
        self.bulk_ready = asyncio.Event()
        self.bulk_ready.set()
        self.closed = False
        self.stream_deflate_enabled = False
        self._encoders = StreamDeflaterPool()
        self.bytes_raw = 0
        self.bytes_wire = 0
        self.stream_bytes: Dict[int, int] = {}
        self.udp_queued = 0
        self.udp_dropped = 0
        self._tx_pool: Optional[concurrent.futures.ThreadPoolExecutor] = (
            concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="easypan-bt-tx")
            if sock is not None and _uses_blocking_bluetooth(sock)
            else None
        )

    def _enqueue_encoded(
        self,
        ftype: int,
        stream_id: int,
        payload: bytes,
        raw_len: int,
        flags: int = 0,
        tier: Optional[int] = None,
    ) -> None:
        if self.closed:
            return
        if len(payload) > MAX_FRAME_PAYLOAD:
            raise ValueError(f"Frame payload {len(payload)} exceeds {MAX_FRAME_PAYLOAD}")
        if ftype == TYPE_UDP_DATA:
            if self.udp_queued + len(payload) > UDP_QUEUE_BYTES:
                self.udp_dropped += 1
                return
            self.udp_queued += len(payload)
        self.bytes_raw += raw_len

        if tier is None:
            if ftype == TYPE_TCP_CLOSE:
                # Behind the stream's own data: jumping the queue cut off its tail.
                tier = 2 if self.is_bulk_stream(stream_id) else 1
            elif ftype in (
                TYPE_DNS_RESP, TYPE_TCP_OPEN, TYPE_TCP_RESET, TYPE_PONG,
                TYPE_PING, TYPE_TCP_ACK_WIN, TYPE_HELLO,
            ):
                tier = 0
            elif ftype == TYPE_TCP_DATA:
                # Monotonic per-stream tier: first 32KB in Tier 1, >32KB demotes to Tier 2.
                # Because Tier 1 always drains before Tier 2, chunks of a stream NEVER reorder.
                total = self.stream_bytes.get(stream_id, 0) + raw_len
                self.stream_bytes[stream_id] = total
                tier = 1 if total <= 32768 else 2
            elif ftype == TYPE_UDP_DATA:
                tier = 1
            else:
                tier = 2

        if tier == 0:
            flags |= FLAG_PRIORITY

        frame = FRAME_HDR.pack(ftype, flags, stream_id, len(payload)) + payload
        self.bytes_wire += len(frame)
        self.queues[tier].append(frame)
        if len(self.queues[2]) >= BULK_QUEUE_HIGH_WATER:
            self.bulk_ready.clear()
        self.has_data.set()

        if ftype in (TYPE_TCP_CLOSE, TYPE_TCP_RESET):
            self._encoders.drop(stream_id)

    def enqueue(self, ftype: int, stream_id: int, payload: bytes, tier: Optional[int] = None, allow_compress: bool = False) -> None:
        if self.closed:
            return
        if allow_compress and ftype == TYPE_TCP_DATA:
            if len(payload) > COMPRESS_CHUNK:
                self.enqueue_tcp(stream_id, payload)
                return
            if self.stream_deflate_enabled:
                res = self._encoders.encode(stream_id, payload)
                if res is not None:
                    comp, comp_flag = res
                    self._enqueue_encoded(ftype, stream_id, comp, len(payload), flags=comp_flag, tier=tier)
                    return
            elif len(payload) >= COMPRESS_MIN_BYTES:
                comp = self.compress(payload)
                if comp is not None and len(comp) <= MAX_FRAME_PAYLOAD:
                    self._enqueue_encoded(ftype, stream_id, comp, len(payload), flags=FLAG_ZLIB, tier=tier)
                    return
        if len(payload) > MAX_FRAME_PAYLOAD and ftype == TYPE_TCP_DATA:
            for i in range(0, len(payload), MAX_TCP_CHUNK):
                part = payload[i : i + MAX_TCP_CHUNK]
                self._enqueue_encoded(ftype, stream_id, part, len(part), flags=0, tier=tier)
            return
        self._enqueue_encoded(ftype, stream_id, payload, len(payload), flags=0, tier=tier)

    @staticmethod
    def compress(payload: bytes) -> Optional[bytes]:
        """The packed payload, or None when it does not save at least 15%."""
        # Air is the bottleneck, not the CPU: 32KB takes ~1ms to pack, ~120ms to send.
        if looks_incompressible(payload):
            return None
        comp = zlib.compress(payload, level=6)
        return comp if len(comp) + 16 < int(len(payload) * 0.85) else None

    def enqueue_tcp(self, stream_id: int, data: bytes) -> None:
        """Compress once per chunk; pack into one frame when compressed, else <=8KB raw frames."""
        if self.closed or not data:
            return
        for off in range(0, len(data), COMPRESS_CHUNK):
            chunk = data[off : off + COMPRESS_CHUNK]
            if self.stream_deflate_enabled:
                res = self._encoders.encode(stream_id, chunk)
                if res is not None:
                    comp, comp_flag = res
                    self._enqueue_encoded(TYPE_TCP_DATA, stream_id, comp, len(chunk), flags=comp_flag)
                    continue
            elif len(chunk) >= COMPRESS_MIN_BYTES:
                comp = self.compress(chunk)
                if comp is not None and len(comp) <= MAX_FRAME_PAYLOAD:
                    self._enqueue_encoded(TYPE_TCP_DATA, stream_id, comp, len(chunk), flags=FLAG_ZLIB)
                    continue
            for i in range(0, len(chunk), MAX_TCP_CHUNK):
                part = chunk[i : i + MAX_TCP_CHUNK]
                self._enqueue_encoded(TYPE_TCP_DATA, stream_id, part, len(part), flags=0)

    def drop_stream(self, stream_id: int) -> None:
        self._encoders.drop(stream_id)
        self.stream_bytes.pop(stream_id, None)

    def close_streams(self) -> None:
        self._encoders.close()
        self.stream_bytes.clear()

    async def wait_bulk_capacity(self) -> None:
        await self.bulk_ready.wait()

    def is_bulk_stream(self, stream_id: int) -> bool:
        """True once a stream passed the interactive 32KB tier (mirrors enqueue tiering)."""
        return self.stream_bytes.get(stream_id, 0) > 32768

    def _pop_next(self) -> Optional[bytes]:
        # Strict priority: Tier 0 always goes first, then Tier 1, then Tier 2.
        for tier in (0, 1, 2):
            if self.queues[tier]:
                frame = self.queues[tier].popleft()
                if frame[0] == TYPE_UDP_DATA:
                    self.udp_queued -= len(frame) - FRAME_HDR.size
                if tier == 2 and len(self.queues[2]) <= BULK_QUEUE_LOW_WATER:
                    self.bulk_ready.set()
                return frame
        return None

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        # Frames are a byte stream to RFCOMM, so a write may end mid-frame. While
        # busy, send whole packets only and keep the remainder for the next write.
        buf = bytearray()
        mtu = self.rfcomm_mtu
        target_batch = self.batch_bytes
        try:
            while not self.closed:
                while len(buf) < target_batch:
                    frame = self._pop_next()
                    if frame is None:
                        break
                    buf += frame
                if not buf:
                    self.has_data.clear()
                    await self.has_data.wait()
                    continue
                size = len(buf)
                if size >= target_batch:
                    size -= size % mtu
                batch = bytes(buf[:size])
                del buf[:size]

                if _uses_blocking_bluetooth(self.sock):
                    await loop.run_in_executor(self._tx_pool, self.sock.sendall, batch)
                else:
                    await asyncio.wait_for(
                        loop.sock_sendall(self.sock, batch), timeout=WRITER_SEND_TIMEOUT
                    )
        except (OSError, asyncio.CancelledError, asyncio.TimeoutError) as e:
            log(f"Writer ended: {e!r}")
        finally:
            self.closed = True
            self.bulk_ready.set()
            if self._tx_pool is not None:
                self._tx_pool.shutdown(wait=False, cancel_futures=True)
                self._tx_pool = None


class FrameReader:
    """Buffered frame parser. One recv() can yield many frames, which matters on
    Windows where every Bluetooth recv() costs a thread hop."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = bytearray()
        self._pos = 0
        self._decoders = StreamInflaterPool()
        self._rx_pool: Optional[concurrent.futures.ThreadPoolExecutor] = (
            concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="easypan-bt-rx")
            if sock is not None and _uses_blocking_bluetooth(sock)
            else None
        )

    def drop_stream(self, stream_id: int) -> None:
        self._decoders.drop(stream_id)

    def close(self) -> None:
        self._decoders.close()
        if self._rx_pool is not None:
            self._rx_pool.shutdown(wait=False, cancel_futures=True)
            self._rx_pool = None

    async def _fill(self, need: int) -> bool:
        loop = asyncio.get_running_loop()
        while len(self._buf) - self._pos < need:
            if self._pos:
                del self._buf[: self._pos]
                self._pos = 0
            # The phone PINGs at least every 5s, so a longer silence means the
            # RFCOMM link is half-dead. Timing out here frees the session slot
            # instead of blackholing the phone until the kernel gives up.
            if _uses_blocking_bluetooth(self.sock):
                chunk = await loop.run_in_executor(self._rx_pool, self.sock.recv, 65536)
            else:
                chunk = await asyncio.wait_for(
                    loop.sock_recv(self.sock, 65536), timeout=SESSION_IDLE_TIMEOUT
                )
            if not chunk:
                return False
            self._buf += chunk
        return True

    async def next(self) -> Optional[Tuple[int, int, bytes]]:
        """(type, stream_id, payload), or None at end of stream.

        Raises StreamCorruptError on a corrupt compressed frame without losing
        framing alignment for subsequent frames.
        """
        if not await self._fill(FRAME_HDR.size):
            return None
        ftype, flags, stream_id, length = FRAME_HDR.unpack_from(self._buf, self._pos)
        if not await self._fill(FRAME_HDR.size + length):
            return None
        start = self._pos + FRAME_HDR.size
        payload = bytes(self._buf[start : start + length])
        self._pos = start + length
        if (flags & FLAG_STREAM_DEFLATE) and (flags & FLAG_ZLIB):
            self._decoders.drop(stream_id)
            raise StreamCorruptError(stream_id, "conflicting compression flags")
        if flags & FLAG_STREAM_DEFLATE:
            payload = self._decoders.decompress(stream_id, payload)
        elif flags & FLAG_ZLIB:
            payload = _decompress_legacy_zlib(stream_id, payload)
        return ftype, stream_id, payload


class UdpRelayEntry:
    def __init__(self, sock: socket.socket, src_port: int, dst_ip: str, dst_port: int, task: asyncio.Task) -> None:
        self.sock = sock
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.task = task
        self.last_used = time.monotonic()


class EasyPanSession:
    """Manages one connected Android phone over an RFCOMM socket."""

    def __init__(
        self,
        sock: socket.socket,
        peer_mac: Optional[str],
        dns: RacingDnsResolver,
        turbo_port: Optional[int] = None,
        rfcomm_mtu: Optional[int] = None,
        batch_mtus: Optional[int] = None,
    ) -> None:
        self.sock = sock
        self.sock_info: Dict[str, int] = {}
        # A timeout (not non-blocking mode) lets a worker thread block in
        # recv/sendall and still notice a half-dead RFCOMM link.
        if _uses_blocking_bluetooth(sock):
            self.sock.settimeout(SESSION_IDLE_TIMEOUT)
            try:
                from win_bt_diag import inspect_rfcomm_socket
                raw_info = inspect_rfcomm_socket(sock)
                self.sock_info = {k: int(v) for k, v in raw_info.items() if isinstance(v, int)}
            except Exception:
                pass
        else:
            self.sock.setblocking(False)
        # Android never goes above RFCOMM_MTU, whatever Windows reports it asked for.
        effective_mtu = min(rfcomm_mtu or self.sock_info.get("so_bth_mtu") or RFCOMM_MTU, RFCOMM_MTU)
        if effective_mtu < 23:
            effective_mtu = RFCOMM_MTU
        self.peer_mac = peer_mac
        self.dns = dns
        self.turbo_port = turbo_port
        self.writer = PriorityFrameWriter(self.sock, rfcomm_mtu=effective_mtu, batch_mtus=batch_mtus)
        self._frames = FrameReader(self.sock)
        self.tcp_writers: Dict[int, asyncio.StreamWriter] = {}
        self.tcp_pending: Dict[int, list[bytes]] = {}
        self.tcp_tasks: Dict[int, asyncio.Task] = {}
        self.udp_relays: Dict[Tuple[int, str, int], UdpRelayEntry] = {}
        self._draining: set = set()
        # Per-stream credit. Off until the phone says it reports consumption.
        self._credit = False
        self._unread: Dict[int, int] = {}
        self._credit_events: Dict[int, asyncio.Event] = {}
        self.app_saver = AppSaver()
        self.closed = False

    async def _reader_loop(self) -> None:
        while not self.closed:
            try:
                frame = await self._frames.next()
            except StreamCorruptError as exc:
                if exc.stream_id not in self.tcp_writers and exc.stream_id not in self.tcp_pending:
                    # Late data for a stream we closed, whose decoder is gone. A
                    # RESET would overtake the stream's queued data and cut it off.
                    continue
                log(f"Corrupt compressed frame on stream {exc.stream_id}: {exc}")
                self._reset_corrupt_stream(exc.stream_id)
                continue
            if frame is None:
                break
            await self._dispatch(*frame)

    def _reset_corrupt_stream(self, stream_id: int) -> None:
        self._frames.drop_stream(stream_id)
        if stream_id != 0:
            self._close_tcp_local(stream_id, reset=True)
            self.writer.enqueue(TYPE_TCP_RESET, stream_id, b"", tier=0)

    async def _wait_credit(self, stream_id: int) -> None:
        while self._credit and self._unread.get(stream_id, 0) >= STREAM_WINDOW:
            event = self._credit_events.setdefault(stream_id, asyncio.Event())
            event.clear()
            await event.wait()

    async def run(self) -> None:
        started = time.monotonic()
        if self.sock_info:
            log(
                f"Session started (peer={self.peer_mac or 'unknown'}, "
                f"mtu={self.writer.rfcomm_mtu}, batch={self.writer.batch_bytes}B, "
                f"sndbuf={self.sock_info.get('so_sndbuf', '?')}, rcvbuf={self.sock_info.get('so_rcvbuf', '?')})"
            )
        else:
            log(f"Session started (peer={self.peer_mac or 'unknown'})")
        disable_sniff_for_peer(self.peer_mac)

        writer_task = asyncio.create_task(self.writer.run())
        gc_task = asyncio.create_task(self._udp_gc_loop())
        reader_task = asyncio.create_task(self._reader_loop())
        try:
            # Whichever side dies first ends the session. Previously a dead
            # writer (e.g. send timeout) left the reader dispatching into a
            # closed queue, silently dropping every frame while the phone
            # still looked connected.
            done, _pending = await asyncio.wait(
                {writer_task, reader_task}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in done:
                if task is reader_task and not task.cancelled() and task.exception() is not None:
                    log(f"Session ended: {task.exception()!r}")
        except (OSError, asyncio.CancelledError) as e:
            log(f"Session ended: {e}")
        finally:
            self.closed = True
            self.writer.closed = True
            self.writer.has_data.set()
            self.writer.close_streams()
            self._frames.close()
            writer_task.cancel()
            reader_task.cancel()
            gc_task.cancel()
            for task in list(self.tcp_tasks.values()):
                task.cancel()
            for w in list(self.tcp_writers.values()):
                try:
                    w.close()
                except Exception:
                    pass
            for entry in list(self.udp_relays.values()):
                entry.task.cancel()
                try:
                    entry.sock.close()
                except Exception:
                    pass
            try:
                self.sock.close()
            except Exception:
                pass
            log(
                f"Session cleaned up (dur={time.monotonic() - started:.0f}s, "
                f"DNS hits={self.dns.hits}, misses={self.dns.misses}, "
                f"raw={self.writer.bytes_raw // 1024}KB, wire={self.writer.bytes_wire // 1024}KB)"
            )

    async def _dispatch(self, ftype: int, stream_id: int, payload: bytes) -> None:
        if ftype == TYPE_PING:
            pong = payload[:8].ljust(8, b"\x00") + struct.pack("!IH", self.dns.hits & 0xFFFFFFFF, len(self.tcp_writers) & 0xFFFF)
            self.writer.enqueue(TYPE_PONG, 0, pong, tier=0)
        elif ftype == TYPE_DNS_REQ:
            if len(payload) >= 14:
                asyncio.create_task(self._handle_dns(payload))
        elif ftype == TYPE_TCP_OPEN:
            if len(payload) == 6:
                dst_ip = socket.inet_ntoa(payload[:4])
                dst_port = struct.unpack("!H", payload[4:6])[0]
                self.tcp_pending[stream_id] = []
                self.app_saver.opened(stream_id, dst_port)
                task = asyncio.create_task(self._open_tcp(stream_id, dst_ip, dst_port))
                self.tcp_tasks[stream_id] = task
        elif ftype == TYPE_TCP_DATA:
            self.app_saver.uploaded(stream_id, payload)
            w = self.tcp_writers.get(stream_id)
            if w is not None and not w.is_closing():
                try:
                    w.write(payload)
                    # Don't block reader loop on drain unless buffer is huge,
                    # and don't spawn an unbounded pile of drain tasks per stream.
                    if w.transport.get_write_buffer_size() > 65536 and stream_id not in self._draining:
                        self._draining.add(stream_id)
                        asyncio.create_task(self._safe_drain(stream_id, w))
                except Exception:
                    self._close_tcp_local(stream_id, reset=True)
            elif stream_id in self.tcp_pending:
                self.tcp_pending[stream_id].append(payload)
            else:
                self._frames.drop_stream(stream_id)
        elif ftype == TYPE_HELLO:
            caps = payload[0] if payload else 0
            self._credit = bool(caps & CAP_CREDIT)
            saver = bool(caps & CAP_APP_SAVER)
            if saver != self.app_saver.enabled:
                self.app_saver.enabled = saver
                log(f"App saver {'on' if saver else 'off'}")
            if caps & CAP_STREAM_DEFLATE:
                self.writer.stream_deflate_enabled = True
            # Reply only to a phone that sent HELLO; old phones ignore TYPE_HELLO.
            self.writer.enqueue(TYPE_HELLO, 0, bytes((SERVER_CAPS,)), tier=0)
        elif ftype == TYPE_TCP_ACK_WIN:
            if len(payload) == 4 and stream_id in self._unread:
                self._unread[stream_id] = max(0, self._unread[stream_id] - struct.unpack("!I", payload)[0])
                event = self._credit_events.get(stream_id)
                if event is not None:
                    event.set()
        elif ftype in (TYPE_TCP_CLOSE, TYPE_TCP_RESET):
            self._frames.drop_stream(stream_id)
            self._close_tcp_local(stream_id, reset=(ftype == TYPE_TCP_RESET))
        elif ftype == TYPE_UDP_DATA:
            if len(payload) >= 8:
                dst_ip = socket.inet_ntoa(payload[:4])
                dst_port, src_port = struct.unpack("!HH", payload[4:8])
                data = payload[8:]
                asyncio.create_task(self._handle_udp(src_port, dst_ip, dst_port, data))

    async def _safe_drain(self, stream_id: int, w: asyncio.StreamWriter) -> None:
        try:
            await w.drain()
        except Exception:
            self._close_tcp_local(stream_id, reset=True)
        finally:
            self._draining.discard(stream_id)

    async def _handle_dns(self, payload: bytes) -> None:
        src_port = payload[:2]
        query = payload[2:]
        resp = await self.dns.resolve(query)
        if resp is None:
            # Fail fast: no response at all left the phone's resolver hanging
            # until its own (long) timeout, which looks like dead internet.
            resp = build_dns_servfail(query)
        if resp:
            self.writer.enqueue(TYPE_DNS_RESP, 0, src_port + resp, tier=0)

    async def _open_tcp(self, stream_id: int, dst_ip: str, dst_port: int) -> None:
        reader: Optional[asyncio.StreamReader] = None
        writer: Optional[asyncio.StreamWriter] = None
        try:
            connect_ip, connect_port = dst_ip, dst_port
            if dst_ip == TURBO_VIRTUAL_IP:
                if dst_port != TURBO_HTTP_PORT or self.turbo_port is None:
                    # Reset non-80 ports (notably 443) immediately so HTTPS-first
                    # browsers fall back to http://10.200.0.1/ without stalling.
                    if not self.closed:
                        self.writer.enqueue(TYPE_TCP_RESET, stream_id, b"", tier=0)
                    return
                connect_ip, connect_port = "127.0.0.1", self.turbo_port

            reader, writer = await asyncio.wait_for(
                open_connection_staggered(connect_ip, connect_port),
                timeout=TCP_CONNECT_TIMEOUT,
            )
            sock = writer.get_extra_info("socket")
            if sock is not None:
                # Chat apps hold connections idle for tens of minutes, and
                # middlebox NATs silently drop idle mappings (often <5 min).
                # 60s probes keep the mapping alive; dead peers surface as
                # CLOSE/RESET so apps reconnect instead of hanging on "sending...".
                configure_tcp_keepalive(sock)

            if self.closed:
                writer.close()
                return

            self.tcp_writers[stream_id] = writer
            pending = self.tcp_pending.pop(stream_id, None)
            if pending:
                for chunk in pending:
                    writer.write(chunk)
                await writer.drain()

            while not self.closed:
                # Only gate streams that are themselves bulk. Gating every
                # stream on the bulk queue let one big download starve all
                # interactive connections behind it.
                if self.writer.is_bulk_stream(stream_id):
                    await self.writer.wait_bulk_capacity()
                await self._wait_credit(stream_id)
                await self.app_saver.wait(stream_id)
                data = await reader.read(COMPRESS_CHUNK)
                self.app_saver.downloaded(stream_id, len(data))
                if not data:
                    self.writer.enqueue(TYPE_TCP_CLOSE, stream_id, b"")
                    break
                self._unread[stream_id] = self._unread.get(stream_id, 0) + len(data)
                self.writer.enqueue_tcp(stream_id, data)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            if not self.closed:
                log(f"TCP {dst_ip}:{dst_port} failed: {exc!r}")
                self.writer.enqueue(TYPE_TCP_RESET, stream_id, b"", tier=0)
        finally:
            self.app_saver.drop(stream_id)
            self.tcp_writers.pop(stream_id, None)
            self.tcp_pending.pop(stream_id, None)
            self.tcp_tasks.pop(stream_id, None)
            self._unread.pop(stream_id, None)
            self._credit_events.pop(stream_id, None)
            self.writer.drop_stream(stream_id)
            self._frames.drop_stream(stream_id)
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass

    def _close_tcp_local(self, stream_id: int, reset: bool = False) -> None:
        self._frames.drop_stream(stream_id)
        self.writer.drop_stream(stream_id)
        self.tcp_pending.pop(stream_id, None)
        w = self.tcp_writers.pop(stream_id, None)
        if w is not None:
            try:
                if reset:
                    w.transport.abort()
                else:
                    w.close()
            except Exception:
                pass
        t = self.tcp_tasks.pop(stream_id, None)
        if t is not None and not t.done():
            t.cancel()

    async def _handle_udp(self, src_port: int, dst_ip: str, dst_port: int, data: bytes) -> None:
        key = (src_port, dst_ip, dst_port)
        entry = self.udp_relays.get(key)
        loop = asyncio.get_running_loop()
        if entry is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                sock.connect((dst_ip, dst_port))
            except OSError:
                sock.close()
                return
            task = asyncio.create_task(self._udp_reader(key, sock))
            entry = UdpRelayEntry(sock, src_port, dst_ip, dst_port, task)
            self.udp_relays[key] = entry
        entry.last_used = time.monotonic()
        try:
            await loop.sock_sendall(entry.sock, data)
        except OSError:
            pass

    async def _udp_reader(self, key: Tuple[int, str, int], sock: socket.socket) -> None:
        src_port, dst_ip, dst_port = key
        ip_bytes = socket.inet_aton(dst_ip)
        hdr = ip_bytes + struct.pack("!HH", dst_port, src_port)
        loop = asyncio.get_running_loop()
        try:
            while not self.closed:
                data = await loop.sock_recv(sock, 2048)
                if not data:
                    break
                entry = self.udp_relays.get(key)
                if entry:
                    entry.last_used = time.monotonic()
                self.writer.enqueue(TYPE_UDP_DATA, 0, hdr + data)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            self.udp_relays.pop(key, None)
            try:
                sock.close()
            except Exception:
                pass

    async def _udp_gc_loop(self) -> None:
        while not self.closed:
            await asyncio.sleep(15)
            now = time.monotonic()
            expired = [k for k, e in self.udp_relays.items() if now - e.last_used > UDP_IDLE_TIMEOUT]
            for k in expired:
                entry = self.udp_relays.pop(k, None)
                if entry:
                    entry.task.cancel()
                    try:
                        entry.sock.close()
                    except Exception:
                        pass


async def start_turbo_server():
    """Start EasyPan Turbo on 127.0.0.1:<ephemeral>; returns None if Turbo cannot start."""
    try:
        import turbo as turbo_mod

        srv = turbo_mod.TurboServer()
        await srv.start()
        return srv
    except Exception as exc:
        log(f"EasyPan Turbo unavailable ({exc!r}); normal tunnel continues unaffected.")
        return None


async def serve_tcp_test(port: int, dns: RacingDnsResolver, turbo_port: Optional[int] = None) -> None:
    """Optional TCP listener (EASYPAN_TCP_PORT) for local testing without Bluetooth.

    Accepts on the asyncio loop directly. Duplicating a Proactor socket with
    os.dup() fails on Windows because fileno() is a SOCKET, not a CRT fd.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(8)
    sock.setblocking(False)
    log(f"Test TCP server listening on 127.0.0.1:{port}")
    loop = asyncio.get_running_loop()
    try:
        while True:
            client, _addr = await loop.sock_accept(sock)
            session = EasyPanSession(client, "tcp-local", dns, turbo_port=turbo_port)
            asyncio.create_task(session.run())
    finally:
        sock.close()


def run_tcp_test_server(
    port: int,
    loop: asyncio.AbstractEventLoop,
    dns: RacingDnsResolver,
    turbo_port: Optional[int] = None,
) -> None:
    asyncio.run_coroutine_threadsafe(serve_tcp_test(port, dns, turbo_port=turbo_port), loop)


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="EasyPan Bluetooth reverse-tethering daemon")
    parser.add_argument(
        "--bt-tune",
        action="store_true",
        help="Opt-in Windows radio/coex tweaks while running (Wi-Fi bg scan off, media streaming on, USB selective suspend off, BT inquiry scan off). Restored on exit/crash.",
    )
    parser.add_argument(
        "--disable-2g-wifi",
        action="store_true",
        help="Admin opt-in: temporarily disable 2.4 GHz mode (WifiProtocol_2g) on Realtek NIC while connected on 5 GHz (brief NIC reset). Restored on exit/crash.",
    )
    parser.add_argument(
        "--bt-restore",
        action="store_true",
        help="Recover/restore any Windows settings saved by a previously crashed --bt-tune run and exit.",
    )
    parser.add_argument(
        "--bt-diag",
        action="store_true",
        help="Print readable Bluetooth, Wi-Fi coexistence, and USB power diagnostics and exit.",
    )
    parser.add_argument(
        "--bt-mtu",
        type=int,
        default=1011,
        help="Requested Windows RFCOMM SO_BTH_MTU (default: 1011 = 3-DH5 max; 0 = OS default).",
    )
    parser.add_argument(
        "--bt-sockbuf",
        type=int,
        default=0,
        help="Windows RFCOMM SO_SNDBUF/SO_RCVBUF in bytes (default: 0 = OS default, 64 KB). "
        "Data in this buffer is past the priority queue: 256 KB is about a second of lag under load.",
    )
    parser.add_argument(
        "--bt-batch-mtus",
        type=int,
        default=7,
        help="RFCOMM MTUs per write batch on Windows (default: 7).",
    )
    return parser.parse_args(argv)


def _main_windows(args: argparse.Namespace) -> None:
    """Winsock RFCOMM server. Same frames as the BlueZ daemon, no extra packages."""
    from win_bt_diag import collect_diagnostics, format_diagnostics
    from win_bt_tune import BluetoothTuner, recover_stale_state

    if args.bt_restore:
        outcomes = recover_stale_state(force=True)
        if not outcomes:
            log("No saved --bt-tune state found to restore.")
        for o in outcomes:
            log(f"[bt-restore] {o.name}: {o.status} ({o.detail})")
        return

    if args.bt_diag:
        print(format_diagnostics(collect_diagnostics()))
        return

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    dns = RacingDnsResolver()

    async def runner() -> None:
        turbo_srv = await start_turbo_server()
        turbo_port = turbo_srv.port if turbo_srv is not None else None
        try:
            tasks = [
                asyncio.create_task(
                    _serve_bluetooth(
                        dns,
                        turbo_port=turbo_port,
                        bt_mtu=args.bt_mtu,
                        bt_sockbuf=args.bt_sockbuf,
                        bt_batch_mtus=args.bt_batch_mtus,
                    )
                )
            ]
            tcp_port = os.environ.get("EASYPAN_TCP_PORT")
            if tcp_port:
                tasks.append(asyncio.create_task(serve_tcp_test(int(tcp_port), dns, turbo_port=turbo_port)))
            await asyncio.gather(*tasks)
        finally:
            if turbo_srv is not None:
                await turbo_srv.close()

    with BluetoothTuner(
        enable_tune=args.bt_tune,
        disable_2g_wifi=args.disable_2g_wifi,
        log_fn=log,
    ):
        try:
            loop.run_until_complete(runner())
        except KeyboardInterrupt:
            log("Shutting down EasyPan server...")
            for task in asyncio.all_tasks(loop):
                task.cancel()
            if asyncio.all_tasks(loop):
                loop.run_until_complete(asyncio.gather(*asyncio.all_tasks(loop), return_exceptions=True))
        finally:
            loop.close()


async def _serve_bluetooth(
    dns: RacingDnsResolver,
    turbo_port: Optional[int] = None,
    *,
    bt_mtu: int = 1011,
    bt_sockbuf: int = 0,
    bt_batch_mtus: int = 7,
) -> None:
    from win_rfcomm import RfcommListener

    holder: Dict[str, Optional[asyncio.Task]] = {"task": None}
    while True:
        listener = RfcommListener(
            EASYPAN_UUID,
            EASYPAN_RFCOMM_CHANNEL,
            "EasyPan Tunnel",
            mtu=bt_mtu,
            sockbuf=bt_sockbuf,
        )
        try:
            listener.start()
            where = listener.local_address or "this PC"
            log(
                f"Listening on RFCOMM channel {listener.bound_channel} "
                f"UUID={EASYPAN_UUID} ({where}, req_mtu={bt_mtu}, sockbuf={bt_sockbuf})"
            )
            if listener.bound_channel != EASYPAN_RFCOMM_CHANNEL:
                log(
                    f"Windows assigned channel {listener.bound_channel} instead of "
                    f"{EASYPAN_RFCOMM_CHANNEL}. SDP clients can still connect; "
                    "the phone's direct-channel fallback will not."
                )
            if listener.sdp_error is not None:
                log(
                    f"SDP advertisement failed ({listener.sdp_error}). "
                    f"Channel {listener.bound_channel} is still listening."
                )
            else:
                log("Advertised EasyPan SDP record")

            def on_client(sock: socket.socket, peer: str) -> None:
                prev = holder["task"]
                if prev is not None and not prev.done():
                    log("Replacing previous active session...")
                    prev.cancel()
                log(f"NewConnection from {peer or 'unknown'}")
                session = EasyPanSession(
                    sock,
                    peer or None,
                    dns,
                    turbo_port=turbo_port,
                    batch_mtus=bt_batch_mtus,
                )
                holder["task"] = asyncio.create_task(session.run())

            await listener.serve(on_client)
        except asyncio.CancelledError:
            raise
        except OSError as exc:
            log(f"Bluetooth listener stopped: {exc}. Retrying in 3s.")
        finally:
            prev = holder["task"]
            if prev is not None and not prev.done():
                prev.cancel()
            listener.close()
        await asyncio.sleep(3)


def main(argv: Optional[list[str]] = None) -> None:
    args = _parse_args(argv)
    if sys.platform == "win32":
        _main_windows(args)
        return
    _main_linux()


def _main_linux() -> None:
    import dbus
    import dbus.mainloop.glib
    import dbus.service
    from gi.repository import GLib

    class EasyPanBluezProfile(dbus.service.Object):
        """BlueZ org.bluez.Profile1 handler that hands RFCOMM fds to the asyncio loop."""

        def __init__(
            self,
            bus: dbus.Bus,
            path: str,
            loop: asyncio.AbstractEventLoop,
            dns: RacingDnsResolver,
            turbo_holder: Dict[str, Optional[int]],
        ) -> None:
            super().__init__(bus, path)
            self.asyncio_loop = loop
            self.dns = dns
            self._turbo_holder = turbo_holder
            self._active_task: Optional[asyncio.Task] = None

        @dbus.service.method("org.bluez.Profile1", in_signature="", out_signature="")
        def Release(self) -> None:
            log("BlueZ Profile1 released.")

        @dbus.service.method("org.bluez.Profile1", in_signature="oha{sv}", out_signature="")
        def NewConnection(self, device_path: str, fd: dbus.types.UnixFd, properties: dict) -> None:
            raw_fd = fd.take()
            sock = socket.fromfd(raw_fd, socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
            os.close(raw_fd)

            peer_mac = None
            if "/dev_" in str(device_path):
                peer_mac = str(device_path).split("/dev_")[-1].replace("_", ":")

            log(f"NewConnection from {device_path} (mac={peer_mac})")
            self.asyncio_loop.call_soon_threadsafe(self._start_session, sock, peer_mac)

        def _start_session(self, sock: socket.socket, peer_mac: Optional[str]) -> None:
            if self._active_task and not self._active_task.done():
                log("Replacing previous active session...")
                self._active_task.cancel()
            session = EasyPanSession(sock, peer_mac, self.dns, turbo_port=self._turbo_holder.get("port"))
            self._active_task = self.asyncio_loop.create_task(session.run())

        @dbus.service.method("org.bluez.Profile1", in_signature="o", out_signature="")
        def RequestDisconnection(self, device_path: str) -> None:
            log(f"RequestDisconnection from {device_path}")

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    asyncio_loop = asyncio.new_event_loop()
    dns = RacingDnsResolver()
    turbo_holder: Dict[str, Optional[int]] = {"port": None}

    def run_asyncio() -> None:
        asyncio.set_event_loop(asyncio_loop)
        asyncio_loop.run_forever()

    t = threading.Thread(target=run_asyncio, daemon=True)
    t.start()

    async def _boot_turbo() -> None:
        srv = await start_turbo_server()
        if srv is not None:
            turbo_holder["port"] = srv.port
        tcp_port = os.environ.get("EASYPAN_TCP_PORT")
        if tcp_port:
            asyncio.create_task(serve_tcp_test(int(tcp_port), dns, turbo_port=turbo_holder.get("port")))

    asyncio.run_coroutine_threadsafe(_boot_turbo(), asyncio_loop)

    bus = dbus.SystemBus()
    profile = EasyPanBluezProfile(bus, EASYPAN_PROFILE_PATH, asyncio_loop, dns, turbo_holder)
    manager = dbus.Interface(bus.get_object("org.bluez", "/org/bluez"), "org.bluez.ProfileManager1")

    service_record = f"""<?xml version="1.0" encoding="UTF-8" ?>
<record>
  <attribute id="0x0001">
    <sequence>
      <uuid value="{EASYPAN_UUID}"/>
      <uuid value="0x1101"/>
    </sequence>
  </attribute>
  <attribute id="0x0004">
    <sequence>
      <sequence>
        <uuid value="0x0100"/>
      </sequence>
      <sequence>
        <uuid value="0x0003"/>
        <uint8 value="{EASYPAN_RFCOMM_CHANNEL}"/>
      </sequence>
    </sequence>
  </attribute>
  <attribute id="0x0005">
    <sequence>
      <uuid value="0x1002"/>
    </sequence>
  </attribute>
  <attribute id="0x0100">
    <text value="EasyPan Tunnel"/>
  </attribute>
</record>"""

    opts = {
        "Name": "EasyPan Tunnel",
        "Role": "server",
        "Channel": dbus.UInt16(EASYPAN_RFCOMM_CHANNEL),
        "ServiceRecord": service_record,
        "RequireAuthentication": dbus.Boolean(False),
        "RequireAuthorization": dbus.Boolean(False),
        "AutoConnect": dbus.Boolean(True),
    }

    try:
        manager.RegisterProfile(EASYPAN_PROFILE_PATH, EASYPAN_UUID, opts)
        log(f"Registered BlueZ RFCOMM Profile UUID={EASYPAN_UUID} on channel {EASYPAN_RFCOMM_CHANNEL}")
    except dbus.exceptions.DBusException as e:
        log(f"Failed to register BlueZ profile: {e}")
        sys.exit(1)

    glib_loop = GLib.MainLoop()

    def on_signal(*_args) -> None:
        log("Shutting down EasyPan server...")
        glib_loop.quit()

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    try:
        glib_loop.run()
    finally:
        try:
            manager.UnregisterProfile(EASYPAN_PROFILE_PATH)
        except Exception:
            pass
        asyncio_loop.call_soon_threadsafe(asyncio_loop.stop)


if __name__ == "__main__":
    main()
