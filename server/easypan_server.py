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

import asyncio
import collections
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

FLAG_ZLIB = 0x01
FLAG_PRIORITY = 0x02

# Tuning
MAX_TCP_CHUNK = 8192          # 8KB chunks fill Bluetooth 3-DH5 frames efficiently
BULK_QUEUE_HIGH_WATER = 20    # Pause bulk socket readers when >=20 chunks (~160KB) queued
BULK_QUEUE_LOW_WATER = 8      # Resume bulk socket readers when <=8 chunks queued
COMPRESS_MIN_BYTES = 256
DNS_UPSTREAMS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
DNS_CACHE_MAX = 4096
UDP_IDLE_TIMEOUT = 60.0
TCP_CONNECT_TIMEOUT = 10.0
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


class PriorityFrameWriter:
    """3-tier priority frame scheduler with bulk backpressure over a single RFCOMM fd."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.queues: Tuple[collections.deque, collections.deque, collections.deque] = (
            collections.deque(),
            collections.deque(),
            collections.deque(),
        )
        self.has_data = asyncio.Event()
        self.bulk_ready = asyncio.Event()
        self.bulk_ready.set()
        self.closed = False
        self.bytes_raw = 0
        self.bytes_wire = 0
        self.stream_bytes: Dict[int, int] = {}

    def enqueue(self, ftype: int, stream_id: int, payload: bytes, tier: Optional[int] = None, allow_compress: bool = False) -> None:
        if self.closed:
            return
        flags = 0
        raw_len = len(payload)
        self.bytes_raw += raw_len

        if allow_compress and raw_len >= COMPRESS_MIN_BYTES:
            comp = zlib.compress(payload, level=1)
            if len(comp) + 16 < int(raw_len * 0.85):
                payload = comp
                flags |= FLAG_ZLIB

        if tier is None:
            if ftype in (TYPE_DNS_RESP, TYPE_TCP_OPEN, TYPE_TCP_CLOSE, TYPE_TCP_RESET, TYPE_PONG, TYPE_PING, TYPE_TCP_ACK_WIN):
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
                if tier == 2 and len(self.queues[2]) <= BULK_QUEUE_LOW_WATER:
                    self.bulk_ready.set()
                return frame
        return None

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            while not self.closed:
                frame = self._pop_next()
                if frame is None:
                    self.has_data.clear()
                    await self.has_data.wait()
                    continue

                # Coalesce multiple frames into one write syscall if ready (up to 7.5KB)
                batch = bytearray(frame)
                while len(batch) < 7500:
                    nxt = self._pop_next()
                    if nxt is None:
                        break
                    batch.extend(nxt)

                if _uses_blocking_bluetooth(self.sock):
                    await loop.run_in_executor(None, self.sock.sendall, bytes(batch))
                else:
                    await asyncio.wait_for(
                        loop.sock_sendall(self.sock, batch), timeout=WRITER_SEND_TIMEOUT
                    )
        except (OSError, asyncio.CancelledError, asyncio.TimeoutError) as e:
            log(f"Writer ended: {e!r}")
        finally:
            self.closed = True
            self.bulk_ready.set()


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

    def __init__(self, sock: socket.socket, peer_mac: Optional[str], dns: RacingDnsResolver) -> None:
        self.sock = sock
        # A timeout (not non-blocking mode) lets a worker thread block in
        # recv/sendall and still notice a half-dead RFCOMM link.
        if _uses_blocking_bluetooth(sock):
            self.sock.settimeout(SESSION_IDLE_TIMEOUT)
        else:
            self.sock.setblocking(False)
        self.peer_mac = peer_mac
        self.dns = dns
        self.writer = PriorityFrameWriter(self.sock)
        self.tcp_writers: Dict[int, asyncio.StreamWriter] = {}
        self.tcp_pending: Dict[int, list[bytes]] = {}
        self.tcp_tasks: Dict[int, asyncio.Task] = {}
        self.udp_relays: Dict[Tuple[int, str, int], UdpRelayEntry] = {}
        self._draining: set = set()
        self.closed = False

    async def _recv_exact(self, n: int) -> Optional[bytes]:
        loop = asyncio.get_running_loop()
        buf = bytearray()
        while len(buf) < n:
            # The phone PINGs at least every 5s, so a longer silence means the
            # RFCOMM link is half-dead. Timing out here frees the session slot
            # instead of blackholing the phone until the kernel gives up.
            if _uses_blocking_bluetooth(self.sock):
                chunk = await loop.run_in_executor(None, self.sock.recv, n - len(buf))
            else:
                chunk = await asyncio.wait_for(
                    loop.sock_recv(self.sock, n - len(buf)), timeout=SESSION_IDLE_TIMEOUT
                )
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    async def _reader_loop(self) -> None:
        while not self.closed:
            hdr = await self._recv_exact(FRAME_HDR.size)
            if not hdr:
                break
            ftype, flags, stream_id, length = FRAME_HDR.unpack(hdr)
            payload = await self._recv_exact(length) if length > 0 else b""
            if payload is None:
                break
            if flags & FLAG_ZLIB:
                try:
                    payload = zlib.decompress(payload)
                except zlib.error:
                    continue
            await self._dispatch(ftype, stream_id, payload)

    async def run(self) -> None:
        started = time.monotonic()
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
                task = asyncio.create_task(self._open_tcp(stream_id, dst_ip, dst_port))
                self.tcp_tasks[stream_id] = task
        elif ftype == TYPE_TCP_DATA:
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
        elif ftype in (TYPE_TCP_CLOSE, TYPE_TCP_RESET):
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
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(dst_ip, dst_port),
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
                data = await reader.read(MAX_TCP_CHUNK)
                if not data:
                    self.writer.enqueue(TYPE_TCP_CLOSE, stream_id, b"", tier=0)
                    break
                self.writer.enqueue(TYPE_TCP_DATA, stream_id, data, allow_compress=True)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            if not self.closed:
                log(f"TCP {dst_ip}:{dst_port} failed: {exc!r}")
                self.writer.enqueue(TYPE_TCP_RESET, stream_id, b"", tier=0)
        finally:
            self.tcp_writers.pop(stream_id, None)
            self.tcp_pending.pop(stream_id, None)
            self.tcp_tasks.pop(stream_id, None)
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass

    def _close_tcp_local(self, stream_id: int, reset: bool = False) -> None:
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


async def serve_tcp_test(port: int, dns: RacingDnsResolver) -> None:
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
            session = EasyPanSession(client, "tcp-local", dns)
            asyncio.create_task(session.run())
    finally:
        sock.close()


def run_tcp_test_server(port: int, loop: asyncio.AbstractEventLoop, dns: RacingDnsResolver) -> None:
    asyncio.run_coroutine_threadsafe(serve_tcp_test(port, dns), loop)


def _main_windows() -> None:
    """Winsock RFCOMM server. Same frames as the BlueZ daemon, no extra packages."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    dns = RacingDnsResolver()

    async def runner() -> None:
        tasks = [asyncio.create_task(_serve_bluetooth(dns))]
        tcp_port = os.environ.get("EASYPAN_TCP_PORT")
        if tcp_port:
            tasks.append(asyncio.create_task(serve_tcp_test(int(tcp_port), dns)))
        await asyncio.gather(*tasks)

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


async def _serve_bluetooth(dns: RacingDnsResolver) -> None:
    from win_rfcomm import RfcommListener

    holder: Dict[str, Optional[asyncio.Task]] = {"task": None}
    while True:
        listener = RfcommListener(EASYPAN_UUID, EASYPAN_RFCOMM_CHANNEL, "EasyPan Tunnel")
        try:
            listener.start()
            where = listener.local_address or "this PC"
            log(
                f"Listening on RFCOMM channel {listener.bound_channel} "
                f"UUID={EASYPAN_UUID} ({where})"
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
                session = EasyPanSession(sock, peer or None, dns)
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


def main() -> None:
    if sys.platform == "win32":
        _main_windows()
        return
    _main_linux()


def _main_linux() -> None:
    import dbus
    import dbus.mainloop.glib
    import dbus.service
    from gi.repository import GLib

    class EasyPanBluezProfile(dbus.service.Object):
        """BlueZ org.bluez.Profile1 handler that hands RFCOMM fds to the asyncio loop."""

        def __init__(self, bus: dbus.Bus, path: str, loop: asyncio.AbstractEventLoop, dns: RacingDnsResolver) -> None:
            super().__init__(bus, path)
            self.asyncio_loop = loop
            self.dns = dns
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
            session = EasyPanSession(sock, peer_mac, self.dns)
            self._active_task = self.asyncio_loop.create_task(session.run())

        @dbus.service.method("org.bluez.Profile1", in_signature="o", out_signature="")
        def RequestDisconnection(self, device_path: str) -> None:
            log(f"RequestDisconnection from {device_path}")

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    asyncio_loop = asyncio.new_event_loop()
    dns = RacingDnsResolver()

    def run_asyncio() -> None:
        asyncio.set_event_loop(asyncio_loop)
        asyncio_loop.run_forever()

    t = threading.Thread(target=run_asyncio, daemon=True)
    t.start()

    # Optional local TCP test mode
    tcp_port = os.environ.get("EASYPAN_TCP_PORT")
    if tcp_port:
        run_tcp_test_server(int(tcp_port), asyncio_loop, dns)

    bus = dbus.SystemBus()
    profile = EasyPanBluezProfile(bus, EASYPAN_PROFILE_PATH, asyncio_loop, dns)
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
