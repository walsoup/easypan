"""Unit tests for Windows BT diagnostics, crash-recoverable tuner, and raw link bench.

All system-tuning tests run strictly against in-memory fakes and temporary files;
no live OS settings are ever modified during tests.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import bt_link_bench as bench
import easypan_server as srv
import win_bt_diag as diag
import win_bt_tune as tune
import win_rfcomm


class FakeWlanBackend:
    def __init__(self, state: Dict[str, Dict[int, bool]], fail_set_opcodes: Optional[Dict[int, Exception]] = None) -> None:
        self.state = {g: dict(v) for g, v in state.items()}
        self.fail_set = dict(fail_set_opcodes or {})
        self.calls: List[Tuple[str, str, int, bool]] = []

    def list_interface_guids(self) -> List[str]:
        return list(self.state.keys())

    def get_bool_opcode(self, guid_str: str, opcode: int) -> bool:
        return self.state[guid_str][opcode]

    def set_bool_opcode(self, guid_str: str, opcode: int, value: bool) -> None:
        self.calls.append(("set", guid_str, opcode, value))
        if opcode in self.fail_set:
            raise self.fail_set[opcode]
        self.state[guid_str][opcode] = value


class FakePowerCfgBackend:
    def __init__(self, scheme: str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", ac: int = 1, dc: int = 1, fail_exc: Optional[Exception] = None) -> None:
        self.scheme = scheme
        self.ac = ac
        self.dc = dc
        self.fail_exc = fail_exc
        self.history: List[Tuple[str, int, int]] = []

    def get_usb_selective_suspend(self) -> Tuple[str, int, int]:
        return self.scheme, self.ac, self.dc

    def set_usb_selective_suspend(self, scheme: str, ac_index: int, dc_index: int) -> None:
        if self.fail_exc is not None:
            raise self.fail_exc
        self.scheme = scheme
        self.ac = ac_index
        self.dc = dc_index
        self.history.append((scheme, ac_index, dc_index))


class FakeBtRadioBackend:
    def __init__(self, discoverable: Optional[bool] = True, fail_exc: Optional[Exception] = None) -> None:
        self.discoverable = discoverable
        self.fail_exc = fail_exc

    def get_discoverable(self) -> Optional[bool]:
        return self.discoverable

    def set_discoverable(self, enabled: bool) -> bool:
        if self.fail_exc is not None:
            raise self.fail_exc
        self.discoverable = enabled
        return True


class FakeWifi2gBackend:
    def __init__(self, adapter: str = "WiFi", band: str = "5 GHz", reg_val: str = "45", fail_exc: Optional[Exception] = None) -> None:
        self.adapter = adapter
        self.band = band
        self.reg_val = reg_val
        self.fail_exc = fail_exc

    def get_active_adapter_and_band(self) -> Tuple[Optional[str], Optional[str]]:
        return self.adapter, self.band

    def get_2g_registry_value(self, adapter_name: str) -> Optional[str]:
        return self.reg_val if adapter_name == self.adapter else None

    def set_2g_registry_value(self, adapter_name: str, reg_value: str) -> None:
        if self.fail_exc is not None:
            raise self.fail_exc
        self.reg_val = reg_value


class DiagnosticsTest(unittest.TestCase):
    def test_decode_samsung_lmp_features(self):
        # Actual LMPFeatures value observed in BTHPORT registry for a Bluetooth 5.2 phone.
        decoded = diag.decode_lmp_features(0x875BFFDBFE8FFEBF)
        self.assertTrue(decoded["supports_3dh5"])
        self.assertTrue(decoded["supports_2dh5"])
        f = decoded["flags"]
        self.assertTrue(f["role_switch"])
        self.assertTrue(f["sniff_mode"])
        self.assertTrue(f["sniff_subrating"])
        self.assertTrue(f["le_supported"])
        self.assertTrue(f["simultaneous_le_bredr"])
        self.assertTrue(f["afh_capable_central"])
        self.assertTrue(f["afh_capable_peripheral"])
        self.assertTrue(f["non_flushable_pbf"])
        self.assertFalse(f["hold_mode"])

    def test_decode_br_only_mask_without_3dh5(self):
        decoded = diag.decode_lmp_features(0x0000000000000003)
        self.assertFalse(decoded["supports_3dh5"])
        self.assertFalse(decoded["supports_2dh5"])
        self.assertTrue(decoded["flags"]["3_slot"])
        self.assertTrue(decoded["flags"]["5_slot"])

    def test_theoretical_3dh5_ceiling_math(self):
        c990 = diag.theoretical_3dh5_ceiling_mbps(990)
        self.assertAlmostEqual(c990["baseband_acl_mbps"], 2.1781, places=3)
        self.assertAlmostEqual(c990["rfcomm_1011_mbps"], 2.1568, places=3)
        self.assertAlmostEqual(c990["rfcomm_effective_mbps"], 2.112, places=3)

        c666 = diag.theoretical_3dh5_ceiling_mbps(666)
        self.assertAlmostEqual(c666["rfcomm_effective_mbps"], 1.4208, places=3)

    def test_bth_addr_roundtrip(self):
        val = diag.parse_bth_addr("02:00:5e:0a:0b:0c")
        self.assertEqual(diag.format_bth_addr(val), "02:00:5E:0A:0B:0C")


class TunerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self._tmp.name) / "bt_tune_state.json"

    def tearDown(self):
        self._tmp.cleanup()

    def _make_backends(self, *, is_admin: bool = True, band: str = "5 GHz", **kwargs):
        wlan = kwargs.get(
            "wlan",
            FakeWlanBackend(
                {
                    "11111111-2222-3333-4444-555555555555": {
                        diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED: True,
                        diag.WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE: False,
                    }
                }
            ),
        )
        powercfg = kwargs.get("powercfg", FakePowerCfgBackend(ac=1, dc=1))
        bt_radio = kwargs.get("bt_radio", FakeBtRadioBackend(discoverable=True))
        wifi_2g = kwargs.get("wifi_2g", FakeWifi2gBackend(band=band, reg_val="45"))
        be = tune.TunerBackends(
            wlan=wlan,
            powercfg=powercfg,
            bt_radio=bt_radio,
            wifi_2g=wifi_2g,
            pid_alive=kwargs.get("pid_alive", lambda _pid: False),
            is_admin=lambda: is_admin,
        )
        return be, wlan, powercfg, bt_radio, wifi_2g

    def test_apply_and_clean_restore(self):
        be, wlan, powercfg, bt_radio, _ = self._make_backends()
        guid = "11111111-2222-3333-4444-555555555555"
        with tune.BluetoothTuner(enable_tune=True, state_path=self.state_path, backends=be) as t:
            self.assertTrue(self.state_path.exists())
            self.assertFalse(wlan.state[guid][diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED])
            self.assertTrue(wlan.state[guid][diag.WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE])
            self.assertEqual((powercfg.ac, powercfg.dc), (0, 0))
            self.assertFalse(bt_radio.discoverable)
            self.assertTrue(all(o.status == "applied" for o in t.apply_outcomes))

        # After exit: everything restored and state file removed.
        self.assertFalse(self.state_path.exists())
        self.assertTrue(wlan.state[guid][diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED])
        self.assertFalse(wlan.state[guid][diag.WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE])
        self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))
        self.assertTrue(bt_radio.discoverable)

    def test_crash_recovery_on_next_start_even_without_flag(self):
        be, wlan, powercfg, bt_radio, _ = self._make_backends()
        guid = "11111111-2222-3333-4444-555555555555"
        t1 = tune.BluetoothTuner(enable_tune=True, state_path=self.state_path, backends=be)
        t1.start()
        # Simulate crash: do NOT call restore(), and overwrite pid with a dead pid.
        saved = json.loads(self.state_path.read_text(encoding="utf-8"))
        saved["pid"] = 999999
        self.state_path.write_text(json.dumps(saved), encoding="utf-8")
        t1._records.clear()  # prevent atexit from restoring t1 during test teardown

        self.assertEqual((powercfg.ac, powercfg.dc), (0, 0))
        self.assertFalse(wlan.state[guid][diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED])

        # Next normal run (enable_tune=False) must automatically recover everything!
        t2 = tune.BluetoothTuner(enable_tune=False, state_path=self.state_path, backends=be)
        t2.start()
        self.assertFalse(self.state_path.exists())
        self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))
        self.assertTrue(wlan.state[guid][diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED])
        self.assertFalse(wlan.state[guid][diag.WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE])
        self.assertTrue(bt_radio.discoverable)

    def test_live_owner_pid_is_not_clobbered_unless_forced(self):
        be, _wlan, powercfg, _bt, _ = self._make_backends(pid_alive=lambda pid: pid == 4242)
        self.state_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "pid": 4242,
                    "records": [
                        {
                            "kind": "usb_selective_suspend",
                            "name": "usb_selective_suspend",
                            "scheme": powercfg.scheme,
                            "previous_ac": 1,
                            "previous_dc": 1,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        powercfg.ac = 0
        powercfg.dc = 0
        out = tune.recover_stale_state(self.state_path, be, force=False)
        self.assertEqual(out[0].status, "skipped")
        self.assertEqual((powercfg.ac, powercfg.dc), (0, 0))
        self.assertTrue(self.state_path.exists())

        out_force = tune.recover_stale_state(self.state_path, be, force=True)
        self.assertEqual(out_force[0].status, "restored")
        self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))
        self.assertFalse(self.state_path.exists())

    def test_partial_permission_error_rolls_back_only_failed_entry(self):
        wlan = FakeWlanBackend(
            {
                "11111111-2222-3333-4444-555555555555": {
                    diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED: True,
                    diag.WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE: False,
                }
            },
            fail_set_opcodes={diag.WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED: PermissionError("denied")},
        )
        be, _, powercfg, _, _ = self._make_backends(wlan=wlan)
        with tune.BluetoothTuner(enable_tune=True, state_path=self.state_path, backends=be) as t:
            by_name = {o.name: o for o in t.apply_outcomes}
            self.assertEqual(by_name["wlan_background_scan"].status, "requires_admin")
            self.assertEqual(by_name["wlan_media_streaming"].status, "applied")
            self.assertEqual(by_name["usb_selective_suspend"].status, "applied")
            saved = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.assertNotIn("wlan_background_scan", [r["name"] for r in saved["records"]])
        self.assertFalse(self.state_path.exists())
        self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))

    def test_half_applied_change_is_put_back(self):
        class HalfPowerCfg(FakePowerCfgBackend):
            def set_usb_selective_suspend(self, scheme, ac_index, dc_index):
                self.ac = ac_index
                if dc_index == 0:
                    raise OSError("DC write failed")
                self.dc = dc_index

        powercfg = HalfPowerCfg(ac=1, dc=1)
        be, _, _, _, _ = self._make_backends(powercfg=powercfg)
        with tune.BluetoothTuner(enable_tune=True, state_path=self.state_path, backends=be) as t:
            by_name = {o.name: o for o in t.apply_outcomes}
            self.assertEqual(by_name["usb_selective_suspend"].status, "error")
            self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))

    def test_disable_2g_wifi_refuses_on_24ghz_and_non_admin_and_works_on_5ghz(self):
        # 1. Refused when not admin
        be_no_admin, _, _, _, wifi_2g = self._make_backends(is_admin=False, band="5 GHz")
        with tune.BluetoothTuner(disable_2g_wifi=True, state_path=self.state_path, backends=be_no_admin) as t:
            self.assertEqual(t.apply_outcomes[0].status, "requires_admin")
            self.assertEqual(wifi_2g.reg_val, "45")

        # 2. Refused when connected on 2.4 GHz (would kill internet!)
        be_24g, _, _, _, wifi_2g_24 = self._make_backends(is_admin=True, band="2.4 GHz")
        with tune.BluetoothTuner(disable_2g_wifi=True, state_path=self.state_path, backends=be_24g) as t:
            self.assertEqual(t.apply_outcomes[0].status, "skipped")
            self.assertEqual(wifi_2g_24.reg_val, "45")

        # 3. Applied and restored cleanly when Admin AND on 5 GHz
        be_5g, _, _, _, wifi_2g_5 = self._make_backends(is_admin=True, band="5 GHz")
        with tune.BluetoothTuner(disable_2g_wifi=True, state_path=self.state_path, backends=be_5g) as t:
            self.assertEqual(t.apply_outcomes[0].status, "applied")
            self.assertEqual(wifi_2g_5.reg_val, "0")
        self.assertEqual(wifi_2g_5.reg_val, "45")
        self.assertFalse(self.state_path.exists())

    def test_failed_restore_retains_state_file_for_retry(self):
        powercfg = FakePowerCfgBackend(ac=1, dc=1)
        be, _, _, _, _ = self._make_backends(powercfg=powercfg)
        t = tune.BluetoothTuner(enable_tune=True, state_path=self.state_path, backends=be)
        t.start()
        powercfg.fail_exc = PermissionError("lost admin")
        out = t.restore()
        self.assertTrue(any(o.name == "usb_selective_suspend" and o.status == "requires_admin" for o in out))
        self.assertTrue(self.state_path.exists())

        # Later admin retry finishes cleanly and deletes state file.
        powercfg.fail_exc = None
        out2 = tune.recover_stale_state(self.state_path, be, force=True)
        self.assertEqual(len(out2), 1)
        self.assertEqual(out2[0].status, "restored")
        self.assertFalse(self.state_path.exists())
        self.assertEqual((powercfg.ac, powercfg.dc), (1, 1))


class RawBenchAndRfcommTest(unittest.IsolatedAsyncioTestCase):
    def test_choose_bench_chunk_size_aligns_to_mtu(self):
        for mtu in (990, 1011, 666):
            cs = bench.choose_bench_chunk_size(mtu, 16)
            self.assertEqual((cs + srv.FRAME_HDR.size) % mtu, 0)
            self.assertLessEqual(cs, 65535)

    def test_end_to_end_raw_bench_and_ab_report(self):
        server_sock, phone_sock = socket.socketpair()
        phone_sock.settimeout(5.0)

        def fake_phone():
            ch = bench._SyncFrameChannel(phone_sock)
            ch.send_frame(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT | srv.CAP_STREAM_DEFLATE | srv.CAP_RAW_BENCH,)))
            down_id = 0
            down_bytes = 0
            down_frames = 0
            down_t0 = 0.0
            while True:
                frame = ch.read_frame()
                if frame is None:
                    break
                ftype, _flags, sid, payload = frame
                if ftype == srv.TYPE_HELLO:
                    continue
                if ftype == srv.TYPE_PING:
                    ch.send_frame(srv.TYPE_PONG, 0, payload[:8].ljust(8, b"\x00") + b"\x00" * 6)
                elif ftype == srv.TYPE_BENCH_START:
                    direction, _bflags, chunk_size, duration_ms, _seed = bench.BENCH_START_FMT.unpack_from(payload)
                    if direction == bench.BENCH_DIR_DOWN:
                        down_id = sid
                        down_bytes = 0
                        down_frames = 0
                        down_t0 = 0.0
                    elif direction == bench.BENCH_DIR_UP:
                        chunk = os.urandom(chunk_size)
                        t0 = time.perf_counter()
                        deadline = t0 + duration_ms / 1000.0
                        sent = 0
                        frames = 0
                        while time.perf_counter() < deadline or frames == 0:
                            ch.send_frame(srv.TYPE_BENCH_DATA, sid, chunk)
                            sent += chunk_size
                            frames += 1
                        ms = max(1, int((time.perf_counter() - t0) * 1000))
                        ch.send_frame(srv.TYPE_BENCH_DONE, sid, bench.BENCH_DONE_FMT.pack(sent, ms, frames))
                elif ftype == srv.TYPE_BENCH_DATA and sid == down_id:
                    if down_t0 == 0.0:
                        down_t0 = time.perf_counter()
                    down_bytes += len(payload)
                    down_frames += 1
                elif ftype == srv.TYPE_BENCH_DONE and sid == down_id:
                    ms = max(1, int((time.perf_counter() - down_t0) * 1000)) if down_t0 else 1
                    ch.send_frame(srv.TYPE_BENCH_DONE, down_id, bench.BENCH_DONE_FMT.pack(down_bytes, ms, down_frames))
            phone_sock.close()

        t = threading.Thread(target=fake_phone, daemon=True)
        t.start()
        try:
            res = bench.run_benchmark_on_socket(
                server_sock,
                peer_mac="02:00:5E:0A:0B:0C",
                duration_s=0.25,
                direction="both",
                write_mtus=8,
                label="test-tuned",
            )
        finally:
            server_sock.close()
        t.join(timeout=3.0)

        self.assertGreater(res["down"]["payload_bytes"], 0)
        self.assertGreater(res["down"]["payload_mbps"], 0)
        self.assertGreater(res["up"]["payload_bytes"], 0)
        self.assertGreater(res["up"]["payload_mbps"], 0)
        self.assertEqual(res["rtt"]["samples"], 12.0)

        baseline = dict(res, label="test-base")
        report = bench.format_report(res, baseline=baseline)
        self.assertIn("A/B Delta vs test-base", report)
        self.assertIn("DOWN (PC -> Phone)", report)
        self.assertIn("UP   (Phone -> PC)", report)

    def test_old_app_without_bench_cap_raises_clear_error(self):
        server_sock, phone_sock = socket.socketpair()

        def old_phone():
            ch = bench._SyncFrameChannel(phone_sock)
            ch.send_frame(srv.TYPE_HELLO, 0, bytes((srv.CAP_CREDIT,)))
            time.sleep(0.1)
            phone_sock.close()

        t = threading.Thread(target=old_phone, daemon=True)
        t.start()
        try:
            with self.assertRaises(RuntimeError) as ctx:
                bench.run_benchmark_on_socket(server_sock, duration_s=0.2)
            self.assertIn("CAP_RAW_BENCH", str(ctx.exception))
        finally:
            server_sock.close()
        t.join(timeout=2.0)

    def test_configure_rfcomm_socket_and_cli_args(self):
        s1, s2 = socket.socketpair()
        try:
            info = win_rfcomm.configure_rfcomm_socket(s1, mtu=0, sockbuf=131072, set_mtu=False)
            self.assertIn("so_sndbuf", info)
            self.assertIn("so_rcvbuf", info)
        finally:
            s1.close()
            s2.close()

        args = srv._parse_args(["--bt-tune", "--bt-mtu", "1011", "--bt-sockbuf", "262144", "--bt-batch-mtus", "16"])
        self.assertTrue(args.bt_tune)
        self.assertFalse(args.disable_2g_wifi)
        self.assertEqual(args.bt_mtu, 1011)
        self.assertEqual(args.bt_sockbuf, 262144)
        self.assertEqual(args.bt_batch_mtus, 16)

    async def test_priority_writer_aligns_to_custom_negotiated_mtu(self):
        ours, theirs = socket.socketpair()
        ours.setblocking(False)
        theirs.setblocking(False)
        writer = srv.PriorityFrameWriter(theirs, rfcomm_mtu=1011, batch_mtus=4)
        self.assertEqual(writer.rfcomm_mtu, 1011)
        self.assertEqual(writer.batch_bytes, 4044)
        writes: List[int] = []
        loop = asyncio.get_running_loop()
        real_sendall = loop.sock_sendall

        async def spy(sock, data):
            if sock is theirs:
                writes.append(len(data))
            await real_sendall(sock, data)

        loop.sock_sendall = spy
        task = asyncio.create_task(writer.run())
        try:
            for _ in range(8):
                writer.enqueue(srv.TYPE_TCP_DATA, 1, os.urandom(4096))
            got = bytearray()
            while len(got) < 8 * (4096 + srv.FRAME_HDR.size):
                got += await asyncio.wait_for(loop.sock_recv(ours, 65536), 3.0)
            busy = [n for n in writes if n >= 4044]
            self.assertTrue(busy)
            self.assertTrue(all(n % 1011 == 0 for n in busy))
        finally:
            loop.sock_sendall = real_sendall
            writer.closed = True
            writer.has_data.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            ours.close()
            theirs.close()


if __name__ == "__main__":
    unittest.main()
