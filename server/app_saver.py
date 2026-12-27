"""App saver: hold video servers to a budget so phone apps pick a lighter quality.

YouTube, X and Instagram measure how fast video arrives and choose a quality to
match. Nothing is decrypted: the server name in the TLS hello is sent in clear.
"""

from __future__ import annotations

import asyncio
import time
from typing import Dict, Optional

VIDEO_RATE = 90 * 1024  # bytes/s shared by a group, about 720 kbit/s: 360p with room to buffer

# Suffix -> group. Meta sends photos and video from the same hosts, so its burst
# is larger: a screen of photos passes at full speed and only long runs are held.
HOSTS = {
    "googlevideo.com": "video",
    "video.twimg.com": "video",
    "video.pscp.tv": "video",
    "cdninstagram.com": "mixed",
    "fbcdn.net": "mixed",
}
BURST = {"video": 256 * 1024, "mixed": 1024 * 1024}
MAX_HELLO = 16 * 1024


def host_group(host: str) -> Optional[str]:
    host = host.lower().rstrip(".")
    for suffix, group in HOSTS.items():
        if host == suffix or host.endswith("." + suffix):
            return group
    return None


def read_sni(data: bytes) -> Optional[str]:
    """Server name from a TLS ClientHello. "" if there is none, None if more bytes are needed."""
    hello = bytearray()
    pos = 0
    while True:  # the hello may span several TLS records
        if len(data) > pos and data[pos] != 0x16:
            return ""
        if len(data) < pos + 5:
            return None
        size = int.from_bytes(data[pos + 3 : pos + 5], "big")
        hello += data[pos + 5 : pos + 5 + size]
        if hello and hello[0] != 1:
            return ""
        if len(hello) >= 4 and len(hello) >= 4 + int.from_bytes(hello[1:4], "big"):
            break
        if len(data) < pos + 5 + size:
            return None
        pos += 5 + size
    try:
        p = 38  # type, length, version, random
        p += 1 + hello[p]  # session id
        p += 2 + int.from_bytes(hello[p : p + 2], "big")  # ciphers
        p += 1 + hello[p]  # compression
        end = min(len(hello), p + 2 + int.from_bytes(hello[p : p + 2], "big"))
        p += 2
        while p + 4 <= end:
            kind = int.from_bytes(hello[p : p + 2], "big")
            size = int.from_bytes(hello[p + 2 : p + 4], "big")
            if kind == 0:
                n = int.from_bytes(hello[p + 7 : p + 9], "big")
                return hello[p + 9 : p + 9 + n].decode("ascii")
            p += 4 + size
    except (IndexError, UnicodeDecodeError):
        pass
    return ""


class Budget:
    """Token bucket. Reads may overdraw it once, then wait until it recovers."""

    def __init__(self, rate: float, burst: float) -> None:
        self.rate, self.burst = rate, burst
        self.tokens = float(burst)
        self.at = time.monotonic()

    def _refill(self) -> None:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.at) * self.rate)
        self.at = now

    def delay(self) -> float:
        self._refill()
        return 0.0 if self.tokens > 0 else -self.tokens / self.rate + 0.005

    def spend(self, n: int) -> None:
        self._refill()
        self.tokens -= n


class AppSaver:
    """One phone session's saver. Flips live and also applies to open streams."""

    def __init__(self, rate: float = VIDEO_RATE) -> None:
        self.enabled = False
        self._budgets = {g: Budget(rate, b) for g, b in BURST.items()}
        self._hellos: Dict[int, bytearray] = {}
        self._groups: Dict[int, str] = {}

    def opened(self, stream_id: int, port: int) -> None:
        self.drop(stream_id)
        if port == 443:
            self._hellos[stream_id] = bytearray()

    def uploaded(self, stream_id: int, data: bytes) -> None:
        hello = self._hellos.get(stream_id)
        if hello is None:
            return
        hello += data
        name = read_sni(hello)
        if name is None and len(hello) < MAX_HELLO:
            return
        del self._hellos[stream_id]
        group = host_group(name or "")
        if group:
            self._groups[stream_id] = group

    async def wait(self, stream_id: int) -> None:
        """Pause a video stream while its group is over budget."""
        while self.enabled and stream_id in self._groups:
            delay = self._budgets[self._groups[stream_id]].delay()
            if delay <= 0:
                return
            await asyncio.sleep(min(delay, 0.25))  # short naps, so switching off is immediate

    def downloaded(self, stream_id: int, size: int) -> None:
        if self.enabled and stream_id in self._groups:
            self._budgets[self._groups[stream_id]].spend(size)

    def drop(self, stream_id: int) -> None:
        self._hellos.pop(stream_id, None)
        self._groups.pop(stream_id, None)
