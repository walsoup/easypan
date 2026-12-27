import asyncio
import os
import ssl
import time
import unittest

import app_saver
import easypan_server as srv
import test_easypan_server as base


def client_hello(host):
    out = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


class ParseTest(unittest.TestCase):
    def test_name_is_read_from_a_real_hello_in_pieces(self):
        hello = client_hello("rr3---sn-x.googlevideo.com")
        for cut in range(len(hello)):
            self.assertIsNone(app_saver.read_sni(hello[:cut]))
        self.assertEqual(app_saver.read_sni(hello), "rr3---sn-x.googlevideo.com")
        body = hello[5:]
        split = b"".join(b"\x16\x03\x01" + len(p).to_bytes(2, "big") + p for p in (body[:50], body[50:]))
        self.assertEqual(app_saver.read_sni(split), "rr3---sn-x.googlevideo.com")

    def test_junk_never_raises(self):
        self.assertEqual(app_saver.read_sni(b"GET / HTTP/1.1"), "")
        self.assertEqual(app_saver.read_sni(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"), "")
        for _ in range(500):
            app_saver.read_sni(b"\x16\x03\x01\x00\x40\x01\x00\x00\x3c" + os.urandom(60))

    def test_only_video_hosts_match(self):
        self.assertEqual(app_saver.host_group("video.twimg.com"), "video")
        self.assertEqual(app_saver.host_group("scontent-mad1-1.cdninstagram.com"), "mixed")
        for host in ("pbs.twimg.com", "www.youtube.com", "notgooglevideo.com", ""):
            self.assertIsNone(app_saver.host_group(host))


class ThrottleTest(unittest.IsolatedAsyncioTestCase):
    asyncSetUp, asyncTearDown = base.SessionTest.asyncSetUp, base.SessionTest.asyncTearDown

    async def fetch(self, stream, host, size):
        """Download size bytes after the phone sends a hello for host, split in two."""
        hello = client_hello(host)

        async def serve(r, w):
            await r.readexactly(len(hello))
            w.write(os.urandom(size))
            await w.drain()
            w.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.cleanup.append(server.close)
        saver = self.session.app_saver
        # The test server cannot sit on port 443, so say that it does.
        saver.opened = lambda sid, _port: app_saver.AppSaver.opened(saver, sid, 443)
        await self.phone.open_stream(stream, server.sockets[0].getsockname()[1])
        start = time.monotonic()
        await self.phone.send(srv.TYPE_TCP_DATA, stream, hello[:100])
        await self.phone.send(srv.TYPE_TCP_DATA, stream, hello[100:])
        self.assertEqual(len(await self.phone.download(stream)), size)
        return time.monotonic() - start

    async def test_video_is_held_and_everything_else_is_not(self):
        self.session.app_saver._budgets["video"] = app_saver.Budget(400_000, 50_000)
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_APP_SAVER,)))
        self.assertLess(await self.fetch(1, "pbs.twimg.com", 600_000), 0.7)
        self.assertGreater(await self.fetch(2, "video.twimg.com", 600_000), 1.0)
        # The phone flips it live with another HELLO.
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT,)))
        self.assertLess(await self.fetch(3, "video.twimg.com", 600_000), 0.7)
        await asyncio.sleep(0.05)
        self.assertEqual(self.session.app_saver._groups, {})


if __name__ == "__main__":
    unittest.main()
