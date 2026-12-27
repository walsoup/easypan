#!/usr/bin/env python3
"""One-command REAL raw Bluetooth link benchmark between Windows and EasyPan Android.

Sends incompressible random bytes directly over the actual Bluetooth RFCOMM
socket in both directions (bypassing the internet, TUN, TCP, compression, and
Turbo proxy), prints Mbit/s + per-second stability + readable link/radio state,
and supports A/B comparison across tweaks.

Usage (Windows):
  python server/bt_link_bench.py --save baseline.json
  python server/bt_link_bench.py --bt-tune --save tuned.json --compare baseline.json
  # Then tap Connect in the EasyPan Android app. One tap runs all four tests, ~30 seconds.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from easypan_server import (
    CAP_RAW_BENCH,
    EASYPAN_RFCOMM_CHANNEL,
    EASYPAN_UUID,
    FRAME_HDR,
    RFCOMM_MTU,
    TYPE_BENCH_DATA,
    TYPE_BENCH_DONE,
    TYPE_BENCH_START,
    TYPE_HELLO,
    TYPE_PING,
    TYPE_PONG,
)
from win_bt_diag import collect_diagnostics, format_diagnostics, inspect_rfcomm_socket, theoretical_3dh5_ceiling_mbps
from win_bt_tune import BluetoothTuner, recover_stale_state

BENCH_DIR_DOWN = 1
BENCH_DIR_UP = 2
BENCH_FLAG_NO_FLUSH = 1
BENCH_START_FMT = struct.Struct("!BBHII")  # direction, flags, chunk_size, duration_ms, seed
BENCH_DONE_FMT = struct.Struct("!QII")    # bytes, elapsed_ms, frames


class _SyncFrameChannel:
    """Buffered blocking frame reader/writer for raw RFCOMM link tests."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = bytearray()
        self._pos = 0

    def send_frame(self, ftype: int, stream_id: int, payload: bytes, flags: int = 0) -> int:
        wire = FRAME_HDR.pack(ftype, flags, stream_id, len(payload)) + payload
        self.sock.sendall(wire)
        return len(wire)

    def _fill(self, need: int) -> bool:
        while len(self._buf) - self._pos < need:
            if self._pos:
                del self._buf[: self._pos]
                self._pos = 0
            chunk = self.sock.recv(65536)
            if not chunk:
                return False
            self._buf += chunk
        return True

    def read_frame(self) -> Optional[Tuple[int, int, int, bytes]]:
        if not self._fill(FRAME_HDR.size):
            return None
        ftype, flags, stream_id, length = FRAME_HDR.unpack_from(self._buf, self._pos)
        if not self._fill(FRAME_HDR.size + length):
            return None
        start = self._pos + FRAME_HDR.size
        payload = bytes(self._buf[start : start + length])
        self._pos = start + length
        return ftype, flags, stream_id, payload


def choose_bench_chunk_size(negotiated_mtu: int, write_mtus: int) -> int:
    """Pick a raw frame payload so (8B header + payload) is an exact multiple of RFCOMM MTU."""
    mtu = max(23, int(negotiated_mtu or RFCOMM_MTU))
    mult = max(1, int(write_mtus))
    total = mtu * mult
    while total - FRAME_HDR.size > 65535 and mult > 1:
        mult -= 1
        total = mtu * mult
    return max(256, total - FRAME_HDR.size)


def _mbps(num_bytes: int, elapsed_s: float) -> float:
    if elapsed_s <= 0:
        return 0.0
    return (num_bytes * 8.0) / (elapsed_s * 1_000_000.0)


def _run_rtt_probe(ch: _SyncFrameChannel, count: int = 12) -> Dict[str, float]:
    samples_ms: List[float] = []
    for seq in range(count):
        t0 = time.perf_counter()
        ch.send_frame(TYPE_PING, 0, struct.pack("!Q", seq))
        while True:
            frame = ch.read_frame()
            if frame is None:
                raise ConnectionError("Link closed during RTT probe")
            ftype, _flags, _sid, payload = frame
            if ftype == TYPE_PONG:
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
                break
            if ftype == TYPE_PING:
                ch.send_frame(TYPE_PONG, 0, payload[:8].ljust(8, b"\x00") + b"\x00" * 6)
    samples_ms.sort()
    p95_idx = min(len(samples_ms) - 1, int(len(samples_ms) * 0.95))
    return {
        "samples": float(len(samples_ms)),
        "min_ms": round(samples_ms[0], 2),
        "median_ms": round(statistics.median(samples_ms), 2),
        "p95_ms": round(samples_ms[p95_idx], 2),
        "max_ms": round(samples_ms[-1], 2),
    }


def _run_down_bench(
    ch: _SyncFrameChannel,
    bench_id: int,
    duration_s: float,
    chunk_size: int,
) -> Dict[str, Any]:
    """Blast incompressible random bytes laptop -> phone and wait for phone's RX completion."""
    # Pre-build a 256 KB ring of os.urandom frames so CPU never limits the transmitter.
    ring_frames: List[bytes] = []
    hdr = FRAME_HDR.pack(TYPE_BENCH_DATA, 0, bench_id, chunk_size)
    num_unique = max(4, min(32, (262144 + chunk_size - 1) // chunk_size))
    for _ in range(num_unique):
        ring_frames.append(hdr + os.urandom(chunk_size))

    duration_ms = int(round(duration_s * 1000))
    ch.send_frame(
        TYPE_BENCH_START,
        bench_id,
        BENCH_START_FMT.pack(BENCH_DIR_DOWN, 0, chunk_size, duration_ms, 0),
    )

    tx_payload = 0
    tx_wire = 0
    frames_sent = 0
    per_sec: List[int] = []
    t_start = time.perf_counter()
    sec_edge = t_start + 1.0
    sec_bytes = 0
    deadline = t_start + duration_s

    while True:
        now = time.perf_counter()
        if now >= deadline and frames_sent > 0:
            break
        wire = ring_frames[frames_sent % num_unique]
        ch.sock.sendall(wire)
        tx_payload += chunk_size
        tx_wire += len(wire)
        sec_bytes += chunk_size
        frames_sent += 1
        now2 = time.perf_counter()
        while now2 >= sec_edge:
            per_sec.append(sec_bytes)
            sec_bytes = 0
            sec_edge += 1.0

    send_elapsed = time.perf_counter() - t_start
    ch.send_frame(
        TYPE_BENCH_DONE,
        bench_id,
        BENCH_DONE_FMT.pack(tx_payload, int(round(send_elapsed * 1000)), frames_sent),
    )

    # Wait until the phone confirms it actually drained every single byte off the radio!
    peer_bytes = 0
    peer_elapsed_ms = 0
    peer_frames = 0
    while True:
        frame = ch.read_frame()
        if frame is None:
            raise ConnectionError("Phone disconnected before completing DOWN benchmark")
        ftype, _flags, sid, payload = frame
        if ftype == TYPE_PING:
            ch.send_frame(TYPE_PONG, 0, payload[:8].ljust(8, b"\x00") + b"\x00" * 6)
            continue
        if ftype == TYPE_BENCH_DONE and sid == bench_id and len(payload) >= BENCH_DONE_FMT.size:
            peer_bytes, peer_elapsed_ms, peer_frames = BENCH_DONE_FMT.unpack_from(payload)
            break

    total_elapsed = time.perf_counter() - t_start
    peer_elapsed_s = peer_elapsed_ms / 1000.0 if peer_elapsed_ms > 0 else total_elapsed
    sec_mbps = [round(_mbps(b, 1.0), 3) for b in per_sec]
    return {
        "direction": "down",
        "chunk_size": chunk_size,
        "frames_sent": frames_sent,
        "peer_frames_rx": peer_frames,
        "payload_bytes": peer_bytes or tx_payload,
        "wire_bytes": tx_wire,
        "wall_elapsed_s": round(total_elapsed, 3),
        "peer_rx_elapsed_s": round(peer_elapsed_s, 3),
        "payload_mbps": round(_mbps(peer_bytes or tx_payload, total_elapsed), 4),
        "wire_mbps": round(_mbps(tx_wire, total_elapsed), 4),
        "peer_rx_mbps": round(_mbps(peer_bytes, peer_elapsed_s), 4),
        "per_sec_tx_mbps": sec_mbps,
    }


def _run_up_bench(
    ch: _SyncFrameChannel,
    bench_id: int,
    duration_s: float,
    chunk_size: int,
    flags: int = 0,
) -> Dict[str, Any]:
    """Ask phone to blast incompressible random bytes phone -> laptop for duration_s."""
    duration_ms = int(round(duration_s * 1000))
    ch.send_frame(
        TYPE_BENCH_START,
        bench_id,
        BENCH_START_FMT.pack(BENCH_DIR_UP, flags, chunk_size, duration_ms, 0),
    )

    rx_payload = 0
    rx_wire = 0
    rx_frames = 0
    peer_bytes = 0
    peer_elapsed_ms = 0
    peer_frames = 0
    t_first: Optional[float] = None
    sec_edge = 0.0
    sec_bytes = 0
    per_sec: List[int] = []

    while True:
        frame = ch.read_frame()
        if frame is None:
            raise ConnectionError("Phone disconnected before completing UP benchmark")
        ftype, _flags, sid, payload = frame
        if ftype == TYPE_PING:
            ch.send_frame(TYPE_PONG, 0, payload[:8].ljust(8, b"\x00") + b"\x00" * 6)
            continue
        if ftype == TYPE_BENCH_DATA and sid == bench_id:
            now = time.perf_counter()
            if t_first is None:
                t_first = now
                sec_edge = now + 1.0
            rx_payload += len(payload)
            rx_wire += FRAME_HDR.size + len(payload)
            rx_frames += 1
            sec_bytes += len(payload)
            while now >= sec_edge:
                per_sec.append(sec_bytes)
                sec_bytes = 0
                sec_edge += 1.0
        elif ftype == TYPE_BENCH_DONE and sid == bench_id:
            if len(payload) >= BENCH_DONE_FMT.size:
                peer_bytes, peer_elapsed_ms, peer_frames = BENCH_DONE_FMT.unpack_from(payload)
            break

    elapsed = (time.perf_counter() - t_first) if t_first is not None else 0.001
    sec_mbps = [round(_mbps(b, 1.0), 3) for b in per_sec]
    return {
        "direction": "up",
        "chunk_size": chunk_size,
        "frames_rx": rx_frames,
        "peer_frames_tx": peer_frames,
        "payload_bytes": rx_payload,
        "wire_bytes": rx_wire,
        "peer_tx_bytes": peer_bytes,
        "elapsed_s": round(elapsed, 3),
        "peer_tx_elapsed_s": round(peer_elapsed_ms / 1000.0, 3) if peer_elapsed_ms else 0.0,
        "payload_mbps": round(_mbps(rx_payload, elapsed), 4),
        "wire_mbps": round(_mbps(rx_wire, elapsed), 4),
        "per_sec_rx_mbps": sec_mbps,
    }


def run_benchmark_on_socket(
    sock: socket.socket,
    *,
    peer_mac: Optional[str] = None,
    duration_s: float = 7.0,
    direction: str = "both",
    write_mtus: int = 7,
    label: str = "",
    tweak_summary: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute the full handshake + raw bidirectional benchmark on an accepted socket."""
    sock.settimeout(max(20.0, duration_s + 15.0))
    ch = _SyncFrameChannel(sock)

    # Wait for phone's initial TYPE_HELLO (must include CAP_RAW_BENCH).
    peer_caps = 0
    hello_deadline = time.perf_counter() + 8.0
    while time.perf_counter() < hello_deadline:
        frame = ch.read_frame()
        if frame is None:
            raise ConnectionError("Peer closed before TYPE_HELLO")
        ftype, _flags, _sid, payload = frame
        if ftype == TYPE_HELLO:
            peer_caps = payload[0] if payload else 0
            ch.send_frame(TYPE_HELLO, 0, bytes((CAP_RAW_BENCH,)))
            break
        if ftype == TYPE_PING:
            ch.send_frame(TYPE_PONG, 0, payload[:8].ljust(8, b"\x00") + b"\x00" * 6)

    if not (peer_caps & CAP_RAW_BENCH):
        raise RuntimeError(
            f"Connected app does not advertise CAP_RAW_BENCH (caps=0x{peer_caps:02X}). "
            "Install the updated debug APK from this worktree and retry."
        )

    sock_info = inspect_rfcomm_socket(sock)
    diag = collect_diagnostics(peer_mac=peer_mac, rfcomm_sock=sock)
    # Android never goes above RFCOMM_MTU, whatever Windows reports it asked for.
    mtu = min(int(sock_info.get("so_bth_mtu") or RFCOMM_MTU), RFCOMM_MTU)
    chunk_size = choose_bench_chunk_size(mtu, write_mtus)

    results: Dict[str, Any] = {
        "label": label or "run",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "peer_mac": peer_mac or "unknown",
        "duration_per_dir_s": duration_s,
        "negotiated_mtu": mtu,
        "write_mtus": write_mtus,
        "chunk_size": chunk_size,
        "tweak_summary": tweak_summary or [],
        "diagnostics": diag,
    }

    bench_id = 1
    if direction in ("both", "down"):
        results["down"] = _run_down_bench(ch, bench_id, duration_s, chunk_size)
        bench_id += 1
        results["down_big"] = _run_down_bench(ch, bench_id, duration_s, choose_bench_chunk_size(mtu, 32))
        bench_id += 1
    if direction in ("both", "up"):
        results["up"] = _run_up_bench(ch, bench_id, duration_s, chunk_size)
        bench_id += 1
        results["up_noflush"] = _run_up_bench(ch, bench_id, duration_s, chunk_size, BENCH_FLAG_NO_FLUSH)
        bench_id += 1
    results["rtt"] = _run_rtt_probe(ch, count=12)
    return results


def format_report(res: Dict[str, Any], baseline: Optional[Dict[str, Any]] = None) -> str:
    diag = res.get("diagnostics") or {}
    th = diag.get("theoretical_3dh5") or theoretical_3dh5_ceiling_mbps(res.get("negotiated_mtu", RFCOMM_MTU))
    cap_baseband = float(th.get("baseband_acl_mbps", 2.1781))
    cap_rfcomm = float(th.get("rfcomm_effective_mbps", 2.112))

    lines: List[str] = [
        "",
        format_diagnostics(diag),
        "",
        f"=== Raw Bluetooth Link Benchmark ({res.get('label', 'run')}) ===",
        f"Chunk    : {res['chunk_size']} B payload (+8 B hdr = {res['chunk_size'] + 8} B, "
        f"mtu={res['negotiated_mtu']}, {res['write_mtus']}x MTU)",
    ]

    for key, title in (
        ("down", "DOWN (PC -> Phone)"),
        ("down_big", "DOWN, 32x MTU writes"),
        ("up", "UP   (Phone -> PC)"),
        ("up_noflush", "UP, phone never flushes"),
    ):
        d = res.get(key)
        if not d:
            continue
        mbps = float(d["payload_mbps"])
        pct_rf = (mbps / cap_rfcomm * 100.0) if cap_rfcomm else 0.0
        pct_bb = (mbps / cap_baseband * 100.0) if cap_baseband else 0.0
        secs = d.get("per_sec_tx_mbps") or d.get("per_sec_rx_mbps") or []
        sec_str = f" | per-s min/max={min(secs):.2f}/{max(secs):.2f}" if secs else ""
        lines.append(
            f"{title}: {mbps:.3f} Mbit/s raw ({d['wire_mbps']:.3f} wire) "
            f"[{pct_rf:.1f}% of RFCOMM@{res['negotiated_mtu']} cap, {pct_bb:.1f}% of 3-DH5 2.178]{sec_str}"
        )

    rtt = res.get("rtt")
    if rtt:
        lines.append(
            f"RTT (12x): min={rtt['min_ms']} ms  median={rtt['median_ms']} ms  "
            f"p95={rtt['p95_ms']} ms  max={rtt['max_ms']} ms"
        )

    if baseline:
        lines.append("")
        lines.append(f"=== A/B Delta vs {baseline.get('label', 'baseline')} ===")
        for key, title in (("down", "DOWN"), ("down_big", "DOWN big"), ("up", "UP  "), ("up_noflush", "UP no flush")):
            cur = (res.get(key) or {}).get("payload_mbps")
            old = (baseline.get(key) or {}).get("payload_mbps")
            if cur is not None and old is not None:
                diff = cur - old
                pct = (diff / old * 100.0) if old > 0 else 0.0
                lines.append(f"{title}: {old:.3f} -> {cur:.3f} Mbit/s ({diff:+.3f} Mbit/s, {pct:+.1f}%)")
        cur_r = (res.get("rtt") or {}).get("median_ms")
        old_r = (baseline.get("rtt") or {}).get("median_ms")
        if cur_r is not None and old_r is not None:
            lines.append(f"RTT : {old_r:.2f} -> {cur_r:.2f} ms ({cur_r - old_r:+.2f} ms)")

    return "\n".join(lines)


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Real raw Bluetooth link throughput benchmark (<30s)")
    p.add_argument("--duration", type=float, default=7.0, help="Seconds per test (default: 7; max 13)")
    p.add_argument("--direction", choices=("both", "down", "up"), default="both")
    p.add_argument("--bt-tune", action="store_true", help="Enable opt-in Windows radio/coex tweaks while running")
    p.add_argument("--disable-2g-wifi", action="store_true", help="Admin opt-in: disable 2.4 GHz Wi-Fi mode while on 5 GHz")
    p.add_argument("--bt-restore", action="store_true", help="Restore any saved --bt-tune state from a crash and exit")
    p.add_argument("--bt-diag", action="store_true", help="Print live Bluetooth/Wi-Fi diagnostics and exit")
    p.add_argument("--bt-mtu", type=int, default=1011, help="Requested Windows SO_BTH_MTU (default: 1011; 0 = OS default)")
    p.add_argument("--bt-sockbuf", type=int, default=0, help="Windows SO_SNDBUF/SO_RCVBUF bytes (default: 0 = OS default)")
    p.add_argument("--write-mtus", type=int, default=7, help="RFCOMM MTUs per raw benchmark frame (default: 7)")
    p.add_argument("--label", default="", help="Label for this run (used in A/B table)")
    p.add_argument("--save", default="", help="Save JSON result to file")
    p.add_argument("--compare", default="", help="Compare against a saved baseline JSON file")
    p.add_argument("--tcp-port", type=int, default=0, help="Listen on 127.0.0.1:<port> instead of Bluetooth RFCOMM (for tests)")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    if args.bt_restore:
        outcomes = recover_stale_state(force=True)
        print("Restored:" if outcomes else "No saved state found.")
        for o in outcomes:
            print(f"  {o.name}: {o.status} ({o.detail})")
        return 0
    if args.bt_diag:
        print(format_diagnostics(collect_diagnostics()))
        return 0

    duration_s = max(1.0, min(13.0, float(args.duration)))
    baseline = json.loads(Path(args.compare).read_text(encoding="utf-8")) if args.compare else None

    def _log(msg: str) -> None:
        print(msg, flush=True)

    with BluetoothTuner(
        enable_tune=args.bt_tune,
        disable_2g_wifi=args.disable_2g_wifi,
        log_fn=_log,
    ) as tuner:
        tweak_summary = [
            {"name": o.name, "status": o.status, "detail": o.detail}
            for o in tuner.apply_outcomes
        ]
        if args.tcp_port:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", args.tcp_port))
            srv.listen(1)
            print(f"Waiting for EasyPan client on 127.0.0.1:{args.tcp_port} ...", flush=True)
            try:
                client, addr = srv.accept()
                try:
                    res = run_benchmark_on_socket(
                        client,
                        peer_mac=f"tcp:{addr[0]}:{addr[1]}",
                        duration_s=duration_s,
                        direction=args.direction,
                        write_mtus=args.write_mtus,
                        label=args.label or ("bt-tune" if args.bt_tune else "baseline"),
                        tweak_summary=tweak_summary,
                    )
                finally:
                    client.close()
            finally:
                srv.close()
        else:
            if sys.platform != "win32":
                print("Direct RFCOMM benchmark listener currently uses Windows Winsock (win_rfcomm.py).", file=sys.stderr)
                return 2
            from win_rfcomm import RfcommListener, configure_rfcomm_socket

            listener = RfcommListener(
                EASYPAN_UUID,
                EASYPAN_RFCOMM_CHANNEL,
                "EasyPan Raw Bench",
                mtu=args.bt_mtu,
                sockbuf=args.bt_sockbuf,
            )
            listener.start()
            try:
                print(
                    f"Listening on RFCOMM ch {listener.bound_channel} (req_mtu={args.bt_mtu}, sockbuf={args.bt_sockbuf}).\n"
                    "Tap Connect in the EasyPan Android app now...",
                    flush=True,
                )
                assert listener._sock is not None
                client, addr = listener._sock.accept()
                configure_rfcomm_socket(client, mtu=0, sockbuf=args.bt_sockbuf, set_mtu=False)
                peer = addr[0] if isinstance(addr, tuple) and addr else str(addr)
                print(f"Connected: {peer}. Running {duration_s:.0f}s/dir raw incompressible link test...", flush=True)
                try:
                    res = run_benchmark_on_socket(
                        client,
                        peer_mac=peer,
                        duration_s=duration_s,
                        direction=args.direction,
                        write_mtus=args.write_mtus,
                        label=args.label or ("bt-tune" if args.bt_tune else "baseline"),
                        tweak_summary=tweak_summary,
                    )
                finally:
                    client.close()
            finally:
                listener.close()

    print(format_report(res, baseline=baseline), flush=True)
    if args.save:
        Path(args.save).write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report to {args.save}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
