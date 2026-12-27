#!/usr/bin/env python3
"""Wire-byte benchmark: legacy per-frame zlib vs per-stream persistent raw deflate.

Stdlib only. Measures exact bytes on the wire (including 8-byte EasyPan frame
headers) through PriorityFrameWriter and verifies lossless round-trip decoding.
Effective KB/s figures are calculations against a 264 KB/s Bluetooth EDR 3-DH5 /
990-byte RFCOMM link ceiling, NOT real radio measurements.
"""

from __future__ import annotations

import os
import random
import zlib
from typing import Iterable, List, Tuple

import easypan_server as srv

LINK_KBS = 264.0  # Theoretical ~264 KB/s ceiling for 990-byte RFCOMM frames over EDR 3-DH5.


def _measure(chunks: Iterable[bytes], stream_deflate: bool) -> Tuple[int, int, int]:
    """Return (raw_bytes, wire_bytes_with_headers, frame_count) and verify round-trip."""
    writer = srv.PriorityFrameWriter(None)
    writer.stream_deflate_enabled = stream_deflate
    decoders = srv.StreamInflaterPool()

    raw_total = bytearray()
    for ch in chunks:
        raw_total += ch
        writer.enqueue_tcp(1, ch)

    wire_bytes = 0
    frame_count = 0
    decoded = bytearray()
    while (frame := writer._pop_next()) is not None:
        wire_bytes += len(frame)
        frame_count += 1
        _ftype, flags, sid, length = srv.FRAME_HDR.unpack_from(frame)
        assert length <= srv.MAX_FRAME_PAYLOAD
        payload = frame[srv.FRAME_HDR.size :]
        if flags & srv.FLAG_STREAM_DEFLATE:
            payload = decoders.decompress(sid, payload)
        elif flags & srv.FLAG_ZLIB:
            payload = zlib.decompress(payload)
        decoded += payload

    assert bytes(decoded) == bytes(raw_total), "Round-trip mismatch!"
    writer.close_streams()
    decoders.close()
    return len(raw_total), wire_bytes, frame_count


def _build_html_json_download() -> List[bytes]:
    """~256 KB of realistic HTML + JSON download delivered in 8 KB–32 KB server reads."""
    rng = random.Random(42)
    doc = bytearray()
    doc += b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: max-age=60\r\n\r\n"
    doc += b"<!doctype html><html><head><title>Feed</title></head><body><main>\n"
    authors = ("alice", "bob", "carol", "dave", "erin")
    tags = ("bluetooth", "networking", "android", "linux", "windows", "python")
    for i in range(1100):
        author = authors[i % len(authors)]
        tag = tags[rng.randrange(len(tags))]
        score = rng.randrange(1, 500)
        doc += (
            f'<article data-id="{10000 + i}" class="post-card">'
            f'<h2>Update #{i} by {author}</h2>'
            f'<p>Status report on {tag} transport layer latency and frame scheduling (score={score}).</p>'
            f'<script type="application/json">{{"id":{10000 + i},"author":"{author}",'
            f'"tag":"{tag}","score":{score},"read":false}}</script></article>\n'
        ).encode("utf-8")
    doc += b"</main></body></html>\n"
    # Slice into mixed 8 KB and 32 KB chunks resembling TCP socket reads.
    chunks: List[bytes] = []
    pos = 0
    sizes = (4096, 8192, 16384, 32768)
    idx = 0
    while pos < len(doc):
        sz = sizes[idx % len(sizes)]
        chunks.append(bytes(doc[pos : pos + sz]))
        pos += sz
        idx += 1
    return chunks


def _build_1360b_uploads() -> List[bytes]:
    """200 phone TUN upload segments (~1360 B each) carrying JSON/HTTP telemetry & text."""
    rng = random.Random(7)
    raw = bytearray()
    raw += b"POST /api/v1/events/batch HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n["
    kinds = ("tap", "scroll", "sync", "heartbeat", "render")
    for i in range(2600):
        sep = b"," if i else b""
        raw += sep + (
            f'{{"seq":{i},"ts":{1735100000 + i},"kind":"{kinds[i % len(kinds)]}",'
            f'"screen":"home","ms":{rng.randrange(4, 120)},"ok":true}}'
        ).encode("utf-8")
    raw += b"]"
    return [bytes(raw[i : i + 1360]) for i in range(0, min(len(raw), 200 * 1360), 1360)]


def _build_small_api_responses() -> List[bytes]:
    """200 small JSON API responses (~160–220 B each, below legacy 256 B threshold) on one keep-alive stream."""
    rng = random.Random(99)
    chunks: List[bytes] = []
    users = ("alice", "bob", "charlie", "dana")
    for i in range(200):
        u = users[i % len(users)]
        resp = (
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\n\r\n"
            f'{{"id":{5000 + i},"user":"{u}","unread":{rng.randrange(0, 12)},'
            f'"status":"online","ts":{1735120000 + i}}}\n'
        ).encode("utf-8")
        chunks.append(resp)
    return chunks


def _build_random_https_media() -> List[bytes]:
    """~284 KB of TLS-framed and raw random bytes standing in for HTTPS / compressed media."""
    rng = random.Random(1234)
    chunks: List[bytes] = []
    # Mix of TLS Application Data records and raw random payloads (no TLS header) at 1360B and 16384B.
    for i in range(32):
        size = 1360 if i % 2 == 0 else 16384
        if i % 4 < 2:
            hdr = b"\x17\x03\x03" + (size - 5).to_bytes(2, "big")
            chunks.append(hdr + rng.randbytes(size - 5))
        else:
            chunks.append(rng.randbytes(size))
    return chunks


def main() -> None:
    workloads = [
        ("HTML/JSON download (4-32 KB reads)", _build_html_json_download()),
        ("1360 B upload segments (JSON/HTTP)", _build_1360b_uploads()),
        ("Small API responses (~180 B each)", _build_small_api_responses()),
        ("Random/TLS bytes (HTTPS/media)", _build_random_https_media()),
    ]

    print("EasyPan Compression Wire-Byte Benchmark (includes 8-byte frame headers)")
    print(f"Effective KB/s is a CALCULATION against a {LINK_KBS:.0f} KB/s EDR 3-DH5 / 990B RFCOMM link, NOT a radio measurement.")
    print()
    header = (
        f"{'Workload':<36} | {'Raw B':>8} | {'Old Wire':>8} | {'New Wire':>8} | "
        f"{'Old KB/s*':>9} | {'New KB/s*':>9} | {'New/Old':>7}"
    )
    print(header)
    print("-" * len(header))

    for name, chunks in workloads:
        raw_b, old_wire, _old_f = _measure(chunks, stream_deflate=False)
        raw_b2, new_wire, _new_f = _measure(chunks, stream_deflate=True)
        assert raw_b == raw_b2
        old_eff = LINK_KBS * (raw_b / old_wire)
        new_eff = LINK_KBS * (raw_b / new_wire)
        gain = old_wire / new_wire
        print(
            f"{name:<36} | {raw_b:>8} | {old_wire:>8} | {new_wire:>8} | "
            f"{old_eff:>9.1f} | {new_eff:>9.1f} | {gain:>6.2f}x"
        )
    print()
    print("* Calculated effective payload throughput = 264 KB/s * (raw_bytes / wire_bytes). Not a live Bluetooth measurement.")


if __name__ == "__main__":
    main()
