"""Tunnel tests with a scripted phone. No Bluetooth needed: `python -m unittest` in server/."""

import asyncio
import os
import random
import socket
import struct
import unittest
from unittest import mock
import zlib

import easypan_server as srv

srv.log = lambda msg: None


class Phone:
    """Speaks the phone's half of the protocol."""

    def __init__(self, sock):
        self.sock = sock
        self.frames = srv.FrameReader(sock)

    async def send(self, ftype, stream=0, payload=b"", flags=0):
        frame = srv.FRAME_HDR.pack(ftype, flags, stream, len(payload)) + payload
        await asyncio.get_running_loop().sock_sendall(self.sock, frame)

    async def open_stream(self, stream, port):
        await self.send(srv.TYPE_TCP_OPEN, stream, socket.inet_aton("127.0.0.1") + struct.pack("!H", port))

    async def download(self, stream, credit=True):
        """Everything the stream delivers before its CLOSE."""
        got = bytearray()
        while True:
            ftype, sid, payload = await asyncio.wait_for(self.frames.next(), 5)
            if sid != stream:
                continue
            if ftype == srv.TYPE_TCP_CLOSE:
                return bytes(got)
            if ftype == srv.TYPE_TCP_DATA:
                got += payload
                if credit:
                    await self.send(srv.TYPE_TCP_ACK_WIN, stream, struct.pack("!I", len(payload)))


class SessionTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.cleanup = []
        ours, theirs = socket.socketpair()
        for s in (ours, theirs):
            s.setblocking(False)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        self.session = srv.EasyPanSession(theirs, None, srv.RacingDnsResolver())
        self.writes = []
        loop = asyncio.get_running_loop()
        real = loop.sock_sendall

        async def spy(sock, data):
            if sock is theirs:
                self.writes.append((len(data), any(self.session.writer.queues)))
            await real(sock, data)

        loop.sock_sendall = spy
        task = asyncio.create_task(self.session.run())
        self.cleanup += [ours.close, task.cancel]
        self.phone = Phone(ours)

    async def asyncTearDown(self):
        for fn in reversed(self.cleanup):
            fn()
        await asyncio.sleep(0.05)

    async def origin(self, body):
        """An internet server that sends body and hangs up."""
        async def serve(_r, w):
            try:
                w.write(body)
                await w.drain()
                w.close()
            except OSError:
                pass
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.cleanup.append(server.close)
        return server.sockets[0].getsockname()[1]

    async def test_download_arrives_whole_before_close(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT,)))
        for stream, body in enumerate((os.urandom(3_000_000), b"{\"key\": \"value\"}\n" * 90_000, b"x"), 1):
            await self.phone.open_stream(stream, await self.origin(body))
            self.assertEqual(await self.phone.download(stream), body)

    async def test_old_app_without_hello_is_not_paced(self):
        body = os.urandom(1_500_000)  # Beyond STREAM_WINDOW, and never acknowledged.
        await self.phone.open_stream(1, await self.origin(body))
        self.assertEqual(await self.phone.download(1, credit=False), body)

    async def test_busy_writes_fill_whole_packets(self):
        await self.phone.open_stream(1, await self.origin(os.urandom(1_000_000)))
        await self.phone.download(1, credit=False)
        busy = [size for size, more in self.writes if size >= srv.BATCH_BYTES]
        self.assertGreater(len(busy), 50)
        self.assertEqual([s for s in busy if s % srv.RFCOMM_MTU], [])

    async def test_unread_stream_stops_at_the_window(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT,)))
        await self.phone.open_stream(1, await self.origin(os.urandom(4_000_000)))
        got = 0
        with self.assertRaises(asyncio.TimeoutError):
            while True:
                ftype, _, payload = await asyncio.wait_for(self.phone.frames.next(), 0.7)
                got += len(payload) if ftype == srv.TYPE_TCP_DATA else 0
        self.assertGreaterEqual(got, srv.STREAM_WINDOW)
        self.assertLess(got, 1_000_000)  # The phone resets a stream at 1MB.

    async def echo_origin(self):
        """An origin server that echoes received bytes back until EOF."""
        async def serve(r, w):
            try:
                while True:
                    chunk = await r.read(16384)
                    if not chunk:
                        break
                    w.write(chunk)
                    await w.drain()
                w.close()
            except OSError:
                pass
        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        self.cleanup.append(server.close)
        return server.sockets[0].getsockname()[1]

    async def test_stream_deflate_negotiation_and_download_roundtrip(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        ftype, sid, payload = await asyncio.wait_for(self.phone.frames.next(), 2)
        self.assertEqual(ftype, srv.TYPE_HELLO)
        self.assertEqual(sid, 0)
        self.assertTrue(payload and (payload[0] & srv.CAP_STREAM_DEFLATE))
        self.assertTrue(self.session.writer.stream_deflate_enabled)

        body = b"".join(
            f'{{"id":{i},"user":"alice","event":"message","text":"hello bluetooth world"}}\n'.encode()
            for i in range(1200)
        )
        await self.phone.open_stream(1, await self.origin(body))
        got = await self.phone.download(1)
        self.assertEqual(got, body)
        self.assertLess(self.session.writer.bytes_wire, len(body) // 5)
        self.assertEqual(self.session.writer._encoders.active_count, 0)

    async def test_stream_deflate_upload_roundtrip_1360b_segments(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        ftype, _, payload = await asyncio.wait_for(self.phone.frames.next(), 2)
        self.assertEqual(ftype, srv.TYPE_HELLO)
        self.assertTrue(payload[0] & srv.CAP_STREAM_DEFLATE)

        port = await self.echo_origin()
        await self.phone.open_stream(1, port)

        pool = srv.StreamDeflaterPool()
        sent = bytearray()
        segments = [
            (f'{{"seq":{i},"payload":"' + ("abcdef0123456789" * 80) + '"}}\n').encode()[:1360]
            for i in range(40)
        ]
        # Interleave a random (incompressible) segment in the middle to verify lockstep.
        segments.insert(15, os.urandom(1360))
        segments.insert(25, b"tiny")  # < STREAM_COMPRESS_MIN_BYTES, sent raw

        for seg in segments:
            sent += seg
            enc = pool.encode(1, seg)
            if enc is not None:
                wire, flag = enc
                await self.phone.send(srv.TYPE_TCP_DATA, 1, wire, flags=flag)
            else:
                await self.phone.send(srv.TYPE_TCP_DATA, 1, seg, flags=0)

        got = bytearray()
        while len(got) < len(sent):
            ftype, sid, data = await asyncio.wait_for(self.phone.frames.next(), 5)
            if ftype == srv.TYPE_TCP_DATA and sid == 1:
                got += data
                await self.phone.send(srv.TYPE_TCP_ACK_WIN, 1, struct.pack("!I", len(data)))
        self.assertEqual(bytes(got), bytes(sent))
        await self.phone.send(srv.TYPE_TCP_CLOSE, 1, b"")
        await asyncio.sleep(0.05)
        self.assertEqual(self.session._frames._decoders.active_count, 0)
        self.assertEqual(self.session.writer._encoders.active_count, 0)

    async def test_old_phone_without_hello_gets_no_hello_and_legacy_zlib(self):
        body = b'{"hello":"world","repeat":12345}\n' * 600
        await self.phone.open_stream(1, await self.origin(body))
        seen_hello = False
        got = bytearray()
        while True:
            ftype, sid, payload = await asyncio.wait_for(self.phone.frames.next(), 5)
            if ftype == srv.TYPE_HELLO:
                seen_hello = True
            if sid == 1 and ftype == srv.TYPE_TCP_DATA:
                got += payload
            if sid == 1 and ftype == srv.TYPE_TCP_CLOSE:
                break
        self.assertFalse(seen_hello)
        self.assertFalse(self.session.writer.stream_deflate_enabled)
        self.assertEqual(bytes(got), body)

    async def test_old_phone_credit_only_hello_uses_legacy_format(self):
        # Old phone sends HELLO with CAP_CREDIT only (no CAP_STREAM_DEFLATE).
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT,)))
        ftype, _, payload = await asyncio.wait_for(self.phone.frames.next(), 2)
        self.assertEqual(ftype, srv.TYPE_HELLO)
        self.assertFalse(self.session.writer.stream_deflate_enabled)

        body = b'{"k":"value","n":42}\n' * 600
        await self.phone.open_stream(1, await self.origin(body))
        self.assertEqual(await self.phone.download(1), body)
        self.assertEqual(self.session.writer._encoders.active_count, 0)

    async def test_legacy_zlib_still_decodes_after_stream_deflate_negotiated(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        await asyncio.wait_for(self.phone.frames.next(), 2)
        port = await self.echo_origin()
        await self.phone.open_stream(1, port)

        raw = b"legacy zlib payload repeated text " * 40
        await self.phone.send(srv.TYPE_TCP_DATA, 1, zlib.compress(raw, level=6), flags=srv.FLAG_ZLIB)
        ftype, sid, data = await asyncio.wait_for(self.phone.frames.next(), 5)
        self.assertEqual((ftype, sid, data), (srv.TYPE_TCP_DATA, 1, raw))
        await self.phone.send(srv.TYPE_TCP_CLOSE, 1, b"")

    async def test_corrupt_stream_deflate_resets_only_that_stream(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        await asyncio.wait_for(self.phone.frames.next(), 2)
        port = await self.echo_origin()
        await self.phone.open_stream(1, port)
        await self.phone.open_stream(2, port)

        pool = srv.StreamDeflaterPool()
        msg1 = b'{"stream":1,"text":"valid opening chunk for stream one"}\n' * 4
        msg2a = b'{"stream":2,"text":"valid opening chunk for stream two"}\n' * 4
        msg2b = b'{"stream":2,"text":"follow-up chunk after stream one corrupts"}\n' * 4

        w1, f1 = pool.encode(1, msg1)
        w2a, f2a = pool.encode(2, msg2a)
        await self.phone.send(srv.TYPE_TCP_DATA, 1, w1, flags=f1)
        await self.phone.send(srv.TYPE_TCP_DATA, 2, w2a, flags=f2a)
        # Inject corrupt stream-deflate garbage on stream 1.
        await self.phone.send(srv.TYPE_TCP_DATA, 1, b"\xff\xfe\xfd\x01\x02\x03", flags=srv.FLAG_STREAM_DEFLATE)
        # Send another valid compressed chunk on stream 2 right after.
        w2b, f2b = pool.encode(2, msg2b)
        await self.phone.send(srv.TYPE_TCP_DATA, 2, w2b, flags=f2b)

        saw_reset_1 = False
        got_2 = bytearray()
        while not (saw_reset_1 and len(got_2) >= len(msg2a) + len(msg2b)):
            ftype, sid, data = await asyncio.wait_for(self.phone.frames.next(), 5)
            if sid == 1 and ftype == srv.TYPE_TCP_RESET:
                saw_reset_1 = True
            elif sid == 2 and ftype == srv.TYPE_TCP_DATA:
                got_2 += data
        self.assertTrue(saw_reset_1)
        self.assertEqual(bytes(got_2), msg2a + msg2b)
        self.assertNotIn(1, self.session._frames._decoders._inflaters)
        await self.phone.send(srv.TYPE_TCP_CLOSE, 2, b"")
        await asyncio.sleep(0.05)
        self.assertEqual(self.session._frames._decoders.active_count, 0)

    async def test_late_upload_after_origin_close_is_not_corruption(self):
        """A RESET here would overtake the download still queued and cut it off."""
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        await asyncio.wait_for(self.phone.frames.next(), 2)

        async def handle(reader, writer):
            await reader.read(65536)
            writer.write(b"bye")
            writer.close()

        origin = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.cleanup.append(origin.close)
        await self.phone.open_stream(1, origin.sockets[0].getsockname()[1])
        pool = srv.StreamDeflaterPool()
        message = b'{"event":"late request on a kept-alive connection"}' * 8
        wire, flag = pool.encode(1, message)
        await self.phone.send(srv.TYPE_TCP_DATA, 1, wire, flags=flag)
        while (await asyncio.wait_for(self.phone.frames.next(), 5))[0] != srv.TYPE_TCP_CLOSE:
            pass
        await asyncio.sleep(0.05)
        for _ in range(3):
            wire, flag = pool.encode(1, message)
            self.assertEqual(flag, srv.FLAG_STREAM_DEFLATE)
            await self.phone.send(srv.TYPE_TCP_DATA, 1, wire, flags=flag)
        await self.phone.send(srv.TYPE_PING, 0, bytes(8))
        ftype, _, _ = await asyncio.wait_for(self.phone.frames.next(), 5)
        self.assertEqual(ftype, srv.TYPE_PONG)
        self.assertEqual(self.session._frames._decoders.active_count, 0)

    async def test_corrupt_legacy_zlib_resets_stream(self):
        port = await self.echo_origin()
        await self.phone.open_stream(7, port)
        await self.phone.send(srv.TYPE_TCP_DATA, 7, b"not valid zlib", flags=srv.FLAG_ZLIB)
        while True:
            ftype, sid, _ = await asyncio.wait_for(self.phone.frames.next(), 5)
            if sid == 7:
                self.assertEqual(ftype, srv.TYPE_TCP_RESET)
                break

    async def test_interleaved_streams_independent_contexts(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        await asyncio.wait_for(self.phone.frames.next(), 2)
        port = await self.echo_origin()
        streams = {
            1: [f'{{"a":{i},"msg":"alpha stream data repeated"}}\n'.encode() * 6 for i in range(10)],
            2: [f'<div><p>beta html block {i}</p></div>\n'.encode() * 6 for i in range(10)],
            3: [os.urandom(512) if i % 2 else (f'gamma text {i} ' * 30).encode() for i in range(10)],
        }
        for sid in streams:
            await self.phone.open_stream(sid, port)

        pool = srv.StreamDeflaterPool()
        for step in range(10):
            for sid, chunks in streams.items():
                enc = pool.encode(sid, chunks[step])
                if enc is not None:
                    wire, flag = enc
                    await self.phone.send(srv.TYPE_TCP_DATA, sid, wire, flags=flag)
                else:
                    await self.phone.send(srv.TYPE_TCP_DATA, sid, chunks[step], flags=0)

        expected = {sid: b"".join(chunks) for sid, chunks in streams.items()}
        got = {sid: bytearray() for sid in streams}
        while any(len(got[s]) < len(expected[s]) for s in streams):
            ftype, sid, data = await asyncio.wait_for(self.phone.frames.next(), 5)
            if ftype == srv.TYPE_TCP_DATA and sid in got:
                got[sid] += data
        for sid in streams:
            self.assertEqual(bytes(got[sid]), expected[sid])
            await self.phone.send(srv.TYPE_TCP_CLOSE, sid, b"")
        await asyncio.sleep(0.05)
        self.assertEqual(self.session._frames._decoders.active_count, 0)
        self.assertEqual(self.session.writer._encoders.active_count, 0)

    async def test_stray_frame_and_session_end_free_contexts(self):
        await self.phone.send(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE,)))
        await asyncio.wait_for(self.phone.frames.next(), 2)
        port = await self.echo_origin()
        await self.phone.open_stream(1, port)

        pool = srv.StreamDeflaterPool()
        msg = b'{"key":"value","text":"stream deflate active"}\n' * 6
        w1, f1 = pool.encode(1, msg)
        await self.phone.send(srv.TYPE_TCP_DATA, 1, w1, flags=f1)
        ftype, sid, data = await asyncio.wait_for(self.phone.frames.next(), 5)
        self.assertEqual((ftype, sid, data), (srv.TYPE_TCP_DATA, 1, msg))
        self.assertEqual(self.session._frames._decoders.active_count, 1)
        self.assertEqual(self.session.writer._encoders.active_count, 1)

        # Stray compressed frame for a closed/unknown stream must not leak a decoder.
        w99, f99 = pool.encode(99, msg)
        await self.phone.send(srv.TYPE_TCP_DATA, 99, w99, flags=f99)
        await asyncio.sleep(0.05)
        self.assertNotIn(99, self.session._frames._decoders._inflaters)

        # Closing the phone socket ends the session abruptly and frees all active contexts.
        self.phone.sock.close()
        await asyncio.sleep(0.1)
        self.assertEqual(self.session._frames._decoders.active_count, 0)
        self.assertEqual(self.session.writer._encoders.active_count, 0)


class WriterTest(unittest.IsolatedAsyncioTestCase):
    async def test_udp_queue_is_bounded_and_recovers(self):
        w = srv.PriorityFrameWriter(None)
        for _ in range(200):
            w.enqueue(srv.TYPE_UDP_DATA, 0, bytes(1200))
        self.assertLessEqual(w.udp_queued, srv.UDP_QUEUE_BYTES)
        self.assertGreater(w.udp_dropped, 0)
        while w._pop_next():
            pass
        self.assertEqual(w.udp_queued, 0)

    async def test_incompressible_reads_stay_in_small_frames(self):
        w = srv.PriorityFrameWriter(None)
        noise, text = os.urandom(32768), (b"some plain text %d " * 1800)[:32768]
        w.enqueue_tcp(1, noise)
        w.enqueue_tcp(2, text)
        frames = []
        while (f := w._pop_next()) is not None:
            frames.append((srv.FRAME_HDR.unpack_from(f), f[srv.FRAME_HDR.size:]))
        self.assertEqual(b"".join(p for h, p in frames if h[2] == 1), noise)
        self.assertTrue(all(len(p) <= srv.MAX_TCP_CHUNK for h, p in frames if h[2] == 1))
        packed = [(h, p) for h, p in frames if h[2] == 2]
        self.assertEqual(len(packed), 1)
        self.assertEqual(zlib.decompress(packed[0][1]), text)

    async def test_reader_survives_any_split(self):
        a, b = socket.socketpair()
        b.setblocking(False)
        rng = random.Random(1)
        sent = [(srv.TYPE_TCP_DATA, i, rng.randbytes(rng.randrange(0, 5000))) for i in range(60)]
        wire = b"".join(srv.FRAME_HDR.pack(t, 0, s, len(p)) + p for t, s, p in sent)

        def feed():
            pos = 0
            while pos < len(wire):
                n = rng.randrange(1, 3000)
                a.sendall(wire[pos:pos + n])
                pos += n
            a.close()

        feeder = asyncio.get_running_loop().run_in_executor(None, feed)
        reader, got = srv.FrameReader(b), []
        while (frame := await reader.next()) is not None:
            got.append(frame)
        await feeder
        b.close()
        self.assertEqual(got, sent)

    async def test_enqueue_tcp_does_not_double_compress(self):
        w = srv.PriorityFrameWriter(None)
        calls = 0
        real_compress = srv.PriorityFrameWriter.compress

        def counting_compress(payload):
            nonlocal calls
            calls += 1
            return real_compress(payload)

        w.compress = counting_compress
        text = (b'{"key":"value","msg":"hello world"}\n' * 950)[:32768]
        w.enqueue_tcp(1, text)
        self.assertEqual(calls, 1)

    async def test_stream_deflate_mixed_and_tls_bypass_and_size_limit(self):
        w = srv.PriorityFrameWriter(None)
        w.stream_deflate_enabled = True
        dec = srv.StreamInflaterPool()

        # Stream 1: mixed compressible JSON, random bytes, small raw bytes, JPEG magic, more JSON.
        chunks = [
            b'{"event":"init","user":"alice","room":"general"}\n' * 4,
            os.urandom(1360),
            b"ok",
            b"\xff\xd8\xff\xe0" + os.urandom(1024),
            b'{"event":"msg","user":"alice","room":"general","body":"hi"}\n' * 4,
            (b'{"big":"chunk","data":"repeated json payload"}\n' * 2500),  # > 65535 raw
        ]
        for ch in chunks:
            w.enqueue_tcp(1, ch)

        # Stream 2: TLS Application Data must bypass compression with 0 active deflaters.
        tls_payload = b"\x17\x03\x03\x05\x00" + os.urandom(1280)
        w.enqueue_tcp(2, tls_payload)
        self.assertEqual(w._encoders.active_count, 1)  # Only stream 1 allocated a deflater

        out1 = bytearray()
        out2 = bytearray()
        while (frame := w._pop_next()) is not None:
            ftype, flags, sid, length = srv.FRAME_HDR.unpack_from(frame)
            self.assertLessEqual(length, srv.MAX_FRAME_PAYLOAD)
            payload = frame[srv.FRAME_HDR.size :]
            self.assertEqual(len(payload), length)
            if flags & srv.FLAG_STREAM_DEFLATE:
                payload = dec.decompress(sid, payload)
            elif flags & srv.FLAG_ZLIB:
                payload = zlib.decompress(payload)
            if sid == 1:
                out1 += payload
            elif sid == 2:
                self.assertEqual(flags & (srv.FLAG_ZLIB | srv.FLAG_STREAM_DEFLATE), 0)
                out2 += payload

        self.assertEqual(bytes(out1), b"".join(chunks))
        self.assertEqual(bytes(out2), tls_payload)
        w.drop_stream(1)
        w.drop_stream(2)
        dec.drop(1)
        self.assertEqual(w._encoders.active_count, 0)
        self.assertEqual(dec.active_count, 0)

    async def test_stream_encoder_pool_bounds_memory(self):
        pool = srv.StreamDeflaterPool(max_encoders=4)
        dec = srv.StreamInflaterPool()
        sample = b'{"key":"value","payload":"compressible repeated json text"}\n' * 10
        for sid in range(1, 12):
            res = pool.encode(sid, sample)
            self.assertIsNotNone(res)
            wire, flag = res
            if flag == srv.FLAG_STREAM_DEFLATE:
                self.assertEqual(dec.decompress(sid, wire), sample)
            else:
                self.assertEqual(flag, srv.FLAG_ZLIB)
                self.assertEqual(zlib.decompress(wire), sample)
        self.assertLessEqual(pool.active_count, 4)
        pool.close()
        dec.close()
        self.assertEqual(pool.active_count, 0)
        self.assertEqual(dec.active_count, 0)

    async def test_new_client_stays_legacy_until_peer_hello(self):
        # Mirrors a new phone talking to an old server that never replies with TYPE_HELLO.
        w = srv.PriorityFrameWriter(None)
        self.assertFalse(w.stream_deflate_enabled)
        text = b'{"a":1,"b":"repeated json text for legacy fallback"}\n' * 12
        w.enqueue(srv.TYPE_TCP_DATA, 1, text, allow_compress=True)
        frame = w._pop_next()
        _ftype, flags, _sid, _length = srv.FRAME_HDR.unpack_from(frame)
        self.assertTrue(flags & srv.FLAG_ZLIB)
        self.assertFalse(flags & srv.FLAG_STREAM_DEFLATE)
        self.assertEqual(zlib.decompress(frame[srv.FRAME_HDR.size :]), text)
        self.assertEqual(w._encoders.active_count, 0)


class StaggeredConnectTest(unittest.IsolatedAsyncioTestCase):
    async def _run(self, behaviours):
        calls = []

        async def fake(host, port):
            what = behaviours[min(len(calls), len(behaviours) - 1)]
            calls.append(what)
            if what == "dead":
                await asyncio.sleep(60)
            if isinstance(what, Exception):
                raise what
            return what

        with mock.patch.object(srv.asyncio, "open_connection", fake), mock.patch.object(
            srv, "TCP_CONNECT_STAGGER", 0.02
        ):
            try:
                return await asyncio.wait_for(srv.open_connection_staggered("x", 443), 2), calls
            except OSError as exc:
                return exc, calls

    async def test_dropped_attempts_are_replaced(self):
        result, calls = await self._run(["dead", "dead", ("r", "w")])
        self.assertEqual(result, ("r", "w"))
        self.assertEqual(len(calls), 3)

    async def test_healthy_connect_opens_one_socket(self):
        result, calls = await self._run([("r", "w")])
        self.assertEqual(len(calls), 1)

    async def test_refusal_is_final(self):
        result, calls = await self._run([ConnectionRefusedError()])
        self.assertIsInstance(result, ConnectionRefusedError)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
