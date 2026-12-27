"""Opt-in, reversible, crash-recoverable Windows radio/coexistence tuner.

Every system setting changed while EasyPan runs is recorded to an atomic state
file BEFORE modification, restored on clean exit, and automatically recovered
on the next startup if a previous process crashed or was killed.

Default ``--bt-tune`` applies ONLY live, non-disconnecting changes:
  1. WLAN AutoConfig background scan OFF  (WlanSetInterface, no Wi-Fi drop)
  2. WLAN AutoConfig media streaming ON   (WlanSetInterface, no Wi-Fi drop)
  3. USB Selective Suspend OFF            (powercfg on active scheme, live)
  4. Bluetooth Inquiry Scan OFF           (BluetoothEnableDiscovery, live)

Optional ``--disable-2g-wifi`` (separate explicit flag, requires Admin, and
refuses if Wi-Fi is currently connected on 2.4 GHz) temporarily disables
Realtek ``WifiProtocol_2g`` so 2.4 GHz Wi-Fi stays dark while EasyPan runs.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import os
import re
import subprocess
import sys
import time
import uuid
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from win_bt_diag import (
    USB_SELECTIVE_SUSPEND_GUID,
    USB_SUBGROUP_GUID,
    WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED,
    WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE,
)

STATE_VERSION = 1


def default_state_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return Path(base) / "EasyPan" / "bt_tune_state.json"


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return False
        try:
            code = wintypes.DWORD(0)
            if k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return False
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    raw = json.dumps(data, indent=2, sort_keys=True)
    tmp.write_text(raw, encoding="utf-8")
    os.replace(tmp, path)


# --- Concrete Windows Backends (injected in tests with fakes) ---

class WlanBackend:
    """ctypes wrapper around wlanapi.dll for live, non-disconnecting Wi-Fi flags.

    One client handle stays open while the tweaks are active, in case Windows
    ties these settings to the handle that set them.
    """

    def __init__(self) -> None:
        self._client: Optional[Tuple[Any, Any]] = None

    def close(self) -> None:
        if self._client is not None:
            wlan, h = self._client
            self._client = None
            wlan.WlanCloseHandle(h, None)

    def _open(self) -> Tuple[Any, Any]:
        if self._client is not None:
            return self._client
        wlan = ctypes.WinDLL("wlanapi.dll", use_last_error=True)
        wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlan.WlanFreeMemory.restype = None
        wlan.WlanQueryInterface.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        wlan.WlanSetInterface.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_int, wintypes.DWORD,
            ctypes.c_void_p, ctypes.c_void_p,
        ]
        neg = wintypes.DWORD(0)
        h = wintypes.HANDLE()
        rc = wlan.WlanOpenHandle(2, None, ctypes.byref(neg), ctypes.byref(h))
        if rc != 0:
            raise OSError(f"WlanOpenHandle failed (winerror={rc})")
        self._client = (wlan, h)
        return self._client

    @staticmethod
    def _guid_from_str(guid_str: str):
        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", wintypes.BYTE * 8),
            ]
        u = uuid.UUID(guid_str)
        g = GUID()
        ctypes.memmove(ctypes.byref(g), u.bytes_le, 16)
        return g

    def list_interface_guids(self) -> List[str]:
        if sys.platform != "win32":
            return []
        from win_bt_diag import probe_wlan_state
        return [w["guid"] for w in probe_wlan_state() if w.get("guid")]

    def get_bool_opcode(self, guid_str: str, opcode: int) -> bool:
        wlan, h = self._open()
        g = self._guid_from_str(guid_str)
        dsize = wintypes.DWORD(0)
        pdata = ctypes.c_void_p()
        vtype = wintypes.DWORD(0)
        rc = wlan.WlanQueryInterface(
            h, ctypes.byref(g), opcode, None,
            ctypes.byref(dsize), ctypes.byref(pdata), ctypes.byref(vtype),
        )
        if rc != 0 or not pdata:
            raise OSError(f"WlanQueryInterface(opcode={opcode}) failed (winerror={rc})")
        try:
            return bool(ctypes.cast(pdata, ctypes.POINTER(wintypes.DWORD)).contents.value)
        finally:
            wlan.WlanFreeMemory(pdata)

    def set_bool_opcode(self, guid_str: str, opcode: int, value: bool) -> None:
        wlan, h = self._open()
        g = self._guid_from_str(guid_str)
        val = wintypes.DWORD(1 if value else 0)
        rc = wlan.WlanSetInterface(
            h, ctypes.byref(g), opcode, ctypes.sizeof(val), ctypes.byref(val), None,
        )
        if rc == 5:
            raise PermissionError(f"WlanSetInterface(opcode={opcode}) requires Administrator (ERROR_ACCESS_DENIED)")
        if rc != 0:
            raise OSError(f"WlanSetInterface(opcode={opcode}) failed (winerror={rc})")
        if self.get_bool_opcode(guid_str, opcode) != bool(value):
            raise OSError(f"Windows accepted opcode={opcode} but did not change it")


class PowerCfgBackend:
    """Wrapper around Windows powercfg.exe for USB Selective Suspend."""

    def get_usb_selective_suspend(self) -> Tuple[str, int, int]:
        p1 = subprocess.run(["powercfg", "/getactivescheme"], capture_output=True, text=True, timeout=5, check=True)
        m = re.search(r"([0-9a-fA-F-]{36})", p1.stdout)
        if not m:
            raise OSError(f"Could not parse active power scheme from: {p1.stdout!r}")
        scheme = m.group(1).lower()
        p2 = subprocess.run(
            ["powercfg", "/query", scheme, USB_SUBGROUP_GUID, USB_SELECTIVE_SUSPEND_GUID],
            capture_output=True, text=True, timeout=5, check=True,
        )
        mac = re.search(r"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", p2.stdout)
        mdc = re.search(r"Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)", p2.stdout)
        if not mac or not mdc:
            raise OSError("Could not parse USB Selective Suspend AC/DC values from powercfg")
        return scheme, int(mac.group(1), 16), int(mdc.group(1), 16)

    def set_usb_selective_suspend(self, scheme: str, ac_index: int, dc_index: int) -> None:
        for flag, idx in (("/setacvalueindex", ac_index), ("/setdcvalueindex", dc_index)):
            proc = subprocess.run(
                ["powercfg", flag, scheme, USB_SUBGROUP_GUID, USB_SELECTIVE_SUSPEND_GUID, str(int(idx))],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout).strip()
                if "denied" in msg.lower() or proc.returncode == 5:
                    raise PermissionError(f"powercfg {flag} requires Administrator: {msg}")
                raise OSError(f"powercfg {flag} failed (rc={proc.returncode}): {msg}")
        act = subprocess.run(["powercfg", "/setactive", scheme], capture_output=True, text=True, timeout=5, check=False)
        if act.returncode != 0:
            raise OSError(f"powercfg /setactive failed (rc={act.returncode}): {(act.stderr or act.stdout).strip()}")


class BtRadioBackend:
    """ctypes wrapper around BluetoothAPIs.dll for inquiry-scan discoverability."""

    def get_discoverable(self) -> Optional[bool]:
        if sys.platform != "win32":
            return None
        bth = ctypes.WinDLL("BluetoothAPIs.dll", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        bth.BluetoothFindRadioClose.argtypes = [wintypes.HANDLE]

        class PARAMS(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD)]

        h_radio = wintypes.HANDLE()
        params = PARAMS(ctypes.sizeof(PARAMS))
        bth.BluetoothFindFirstRadio.argtypes = [ctypes.POINTER(PARAMS), ctypes.POINTER(wintypes.HANDLE)]
        bth.BluetoothFindFirstRadio.restype = wintypes.HANDLE
        h_find = bth.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(h_radio))
        if not h_find:
            return None
        try:
            bth.BluetoothIsDiscoverable.argtypes = [wintypes.HANDLE]
            bth.BluetoothIsDiscoverable.restype = wintypes.BOOL
            return bool(bth.BluetoothIsDiscoverable(h_radio))
        finally:
            k32.CloseHandle(h_radio)
            bth.BluetoothFindRadioClose(h_find)

    def set_discoverable(self, enabled: bool) -> bool:
        if sys.platform != "win32":
            return False
        bth = ctypes.WinDLL("BluetoothAPIs.dll", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        bth.BluetoothFindRadioClose.argtypes = [wintypes.HANDLE]

        class PARAMS(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD)]

        h_radio = wintypes.HANDLE()
        params = PARAMS(ctypes.sizeof(PARAMS))
        bth.BluetoothFindFirstRadio.argtypes = [ctypes.POINTER(PARAMS), ctypes.POINTER(wintypes.HANDLE)]
        bth.BluetoothFindFirstRadio.restype = wintypes.HANDLE
        h_find = bth.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(h_radio))
        if not h_find:
            raise OSError("Bluetooth radio unavailable (turned off)")
        try:
            bth.BluetoothEnableDiscovery.argtypes = [wintypes.HANDLE, wintypes.BOOL]
            bth.BluetoothEnableDiscovery.restype = wintypes.BOOL
            ok = bool(bth.BluetoothEnableDiscovery(h_radio, bool(enabled)))
            if not ok:
                err = ctypes.get_last_error()
                if err == 5:
                    raise PermissionError("BluetoothEnableDiscovery requires Administrator")
                raise OSError(f"BluetoothEnableDiscovery failed (winerror={err})")
            return True
        finally:
            k32.CloseHandle(h_radio)
            bth.BluetoothFindRadioClose(h_find)


class Wifi2gBackend:
    """Explicit opt-in backend for Realtek WifiProtocol_2g (5 GHz connections only)."""

    def get_active_adapter_and_band(self) -> Tuple[Optional[str], Optional[str]]:
        if sys.platform != "win32":
            return None, None
        from win_bt_diag import probe_wlan_state
        for w in probe_wlan_state():
            if w.get("adapter_name"):
                return str(w["adapter_name"]), str(w.get("band") or "")
        return None, None

    def get_2g_registry_value(self, adapter_name: str) -> Optional[str]:
        ps = (
            f"$p = Get-NetAdapterAdvancedProperty -Name '{adapter_name}' "
            "-RegistryKeyword 'WifiProtocol_2g' -ErrorAction SilentlyContinue; "
            "if ($p) { $p.RegistryValue[0] }"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=8, check=False)
        val = proc.stdout.strip()
        return val if val else None

    def set_2g_registry_value(self, adapter_name: str, reg_value: str) -> None:
        ps = (
            f"Set-NetAdapterAdvancedProperty -Name '{adapter_name}' "
            f"-RegistryKeyword 'WifiProtocol_2g' -RegistryValue '{reg_value}'"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=15, check=False)
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()
            if "access" in msg.lower() or "permission" in msg.lower() or "denied" in msg.lower():
                raise PermissionError(f"Set-NetAdapterAdvancedProperty requires Administrator: {msg}")
            raise OSError(f"Set-NetAdapterAdvancedProperty failed: {msg}")


@dataclass
class TweakOutcome:
    name: str
    status: str  # "applied", "unchanged", "skipped", "requires_admin", "error", "restored"
    detail: str = ""
    previous: Any = None
    applied_value: Any = None


@dataclass
class TunerBackends:
    wlan: Any = field(default_factory=WlanBackend)
    powercfg: Any = field(default_factory=PowerCfgBackend)
    bt_radio: Any = field(default_factory=BtRadioBackend)
    wifi_2g: Any = field(default_factory=Wifi2gBackend)
    pid_alive: Callable[[int], bool] = is_pid_alive
    is_admin: Callable[[], bool] = is_windows_admin


def _restore_recorded_entries(
    records: List[Dict[str, Any]],
    backends: TunerBackends,
) -> Tuple[List[TweakOutcome], List[Dict[str, Any]]]:
    """Restore saved settings in reverse order. Returns (outcomes, failed_records)."""
    outcomes: List[TweakOutcome] = []
    failed: List[Dict[str, Any]] = []
    for rec in reversed(records):
        kind = rec.get("kind")
        try:
            if kind == "wlan_bool":
                backends.wlan.set_bool_opcode(rec["guid"], int(rec["opcode"]), bool(rec["previous"]))
                outcomes.append(TweakOutcome(rec["name"], "restored", f"{rec['guid']} -> {rec['previous']}", rec["previous"]))
            elif kind == "usb_selective_suspend":
                backends.powercfg.set_usb_selective_suspend(
                    rec["scheme"], int(rec["previous_ac"]), int(rec["previous_dc"]),
                )
                outcomes.append(
                    TweakOutcome(
                        rec["name"], "restored",
                        f"scheme={rec['scheme']} AC={rec['previous_ac']} DC={rec['previous_dc']}",
                    )
                )
            elif kind == "bt_discoverable":
                backends.bt_radio.set_discoverable(bool(rec["previous"]))
                outcomes.append(TweakOutcome(rec["name"], "restored", f"discoverable -> {rec['previous']}"))
            elif kind == "wifi_2g_protocol":
                backends.wifi_2g.set_2g_registry_value(rec["adapter"], str(rec["previous"]))
                outcomes.append(TweakOutcome(rec["name"], "restored", f"{rec['adapter']} WifiProtocol_2g -> {rec['previous']}"))
            else:
                outcomes.append(TweakOutcome(str(kind), "skipped", "unknown record kind"))
        except PermissionError as exc:
            outcomes.append(TweakOutcome(rec.get("name", str(kind)), "requires_admin", str(exc)))
            failed.append(rec)
        except Exception as exc:
            outcomes.append(TweakOutcome(rec.get("name", str(kind)), "error", str(exc)))
            failed.append(rec)
    return outcomes, list(reversed(failed))


def recover_stale_state(
    state_path: Optional[Path] = None,
    backends: Optional[TunerBackends] = None,
    force: bool = False,
) -> List[TweakOutcome]:
    """Recover settings saved by a previous run that crashed before exiting."""
    path = state_path or default_state_path()
    if not path.exists():
        return []
    be = backends or TunerBackends()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [TweakOutcome("state_file", "error", f"corrupt state file {path}: {exc}")]

    pid = int(data.get("pid") or 0)
    if not force and pid and be.pid_alive(pid):
        return [TweakOutcome("state_file", "skipped", f"owner pid {pid} is still running")]

    records = list(data.get("records") or [])
    if not records:
        try:
            path.unlink()
        except OSError:
            pass
        return []

    outcomes, failed = _restore_recorded_entries(records, be)
    if not failed:
        try:
            path.unlink()
        except OSError:
            pass
    else:
        data["records"] = failed
        data["last_recovery_attempt"] = time.time()
        _atomic_write_json(path, data)
    return outcomes


class BluetoothTuner:
    """Context manager applying opt-in Windows coexistence/power tweaks safely."""

    def __init__(
        self,
        enable_tune: bool = False,
        disable_2g_wifi: bool = False,
        state_path: Optional[Path] = None,
        backends: Optional[TunerBackends] = None,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.enable_tune = enable_tune
        self.disable_2g_wifi = disable_2g_wifi
        self.state_path = state_path or default_state_path()
        self.backends = backends or TunerBackends()
        self.log = log_fn or (lambda _m: None)
        self._records: List[Dict[str, Any]] = []
        self._atexit_registered = False
        self._restored = False
        self.apply_outcomes: List[TweakOutcome] = []
        self.recovery_outcomes: List[TweakOutcome] = []

    def _persist(self) -> None:
        if not self._records:
            if self.state_path.exists():
                try:
                    self.state_path.unlink()
                except OSError:
                    pass
            return
        payload = {
            "version": STATE_VERSION,
            "pid": os.getpid(),
            "created_at": time.time(),
            "records": self._records,
        }
        _atomic_write_json(self.state_path, payload)

    def _record_and_apply(self, record: Dict[str, Any], apply_fn: Callable[[], None]) -> TweakOutcome:
        # Persist the original value BEFORE mutating the OS so even a hard power
        # cut or SIGKILL right after the OS call leaves a recoverable breadcrumb.
        self._records.append(record)
        self._persist()
        try:
            apply_fn()
            return TweakOutcome(
                name=record["name"],
                status="applied",
                detail=record.get("detail", ""),
                previous=record.get("previous"),
                applied_value=record.get("target"),
            )
        except Exception as exc:
            # The change may be half done (AC set, DC refused), so put it back now.
            # Keep the record for exit or the next start if that fails too, unless
            # both were refused: then nothing was changed.
            denied = isinstance(exc, PermissionError)
            undo, failed = _restore_recorded_entries([record], self.backends)
            if not failed or (denied and undo[0].status == "requires_admin"):
                self._records.pop()
            self._persist()
            return TweakOutcome(record["name"], "requires_admin" if denied else "error", str(exc))

    def start(self) -> List[TweakOutcome]:
        # Always check for a crashed prior session first, even if tuning is off now.
        self.recovery_outcomes = recover_stale_state(self.state_path, self.backends, force=False)
        for o in self.recovery_outcomes:
            self.log(f"[bt-tune] crash-recovery {o.name}: {o.status} ({o.detail})")

        if not self.enable_tune and not self.disable_2g_wifi:
            return []

        if not self._atexit_registered:
            atexit.register(self.restore)
            self._atexit_registered = True

        outcomes: List[TweakOutcome] = []
        if self.enable_tune:
            outcomes.extend(self._apply_wlan_tweaks())
            outcomes.append(self._apply_usb_suspend_tweak())
            outcomes.append(self._apply_bt_discoverable_tweak())
        if self.disable_2g_wifi:
            outcomes.append(self._apply_disable_2g_wifi())

        self.apply_outcomes = outcomes
        for o in outcomes:
            self.log(f"[bt-tune] {o.name}: {o.status} ({o.detail})")
        return outcomes

    def _apply_wlan_tweaks(self) -> List[TweakOutcome]:
        outcomes: List[TweakOutcome] = []
        try:
            guids = self.backends.wlan.list_interface_guids()
        except Exception as exc:
            return [TweakOutcome("wlan_enum", "error", str(exc))]
        if not guids:
            return [TweakOutcome("wlan_enum", "skipped", "no WLAN interfaces found")]

        for guid in guids:
            for name, opcode, target in (
                ("wlan_background_scan", WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED, False),
                ("wlan_media_streaming", WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE, True),
            ):
                try:
                    prev = bool(self.backends.wlan.get_bool_opcode(guid, opcode))
                except Exception as exc:
                    outcomes.append(TweakOutcome(name, "error", str(exc)))
                    continue
                if prev == target:
                    outcomes.append(TweakOutcome(name, "unchanged", f"already {target}", previous=prev, applied_value=target))
                    continue
                rec = {
                    "kind": "wlan_bool",
                    "name": name,
                    "guid": guid,
                    "opcode": opcode,
                    "previous": prev,
                    "target": target,
                    "detail": f"{prev} -> {target} (live, no Wi-Fi drop)",
                }
                outcomes.append(
                    self._record_and_apply(
                        rec,
                        lambda g=guid, op=opcode, t=target: self.backends.wlan.set_bool_opcode(g, op, t),
                    )
                )
        return outcomes

    def _apply_usb_suspend_tweak(self) -> TweakOutcome:
        try:
            scheme, prev_ac, prev_dc = self.backends.powercfg.get_usb_selective_suspend()
        except Exception as exc:
            return TweakOutcome("usb_selective_suspend", "error", str(exc))
        if prev_ac == 0 and prev_dc == 0:
            return TweakOutcome("usb_selective_suspend", "unchanged", "already disabled on AC & DC", previous=(0, 0), applied_value=(0, 0))
        rec = {
            "kind": "usb_selective_suspend",
            "name": "usb_selective_suspend",
            "scheme": scheme,
            "previous": {"ac": prev_ac, "dc": prev_dc},
            "previous_ac": prev_ac,
            "previous_dc": prev_dc,
            "target": {"ac": 0, "dc": 0},
            "detail": f"AC {prev_ac}->0, DC {prev_dc}->0 on scheme {scheme}",
        }
        return self._record_and_apply(
            rec,
            lambda s=scheme: self.backends.powercfg.set_usb_selective_suspend(s, 0, 0),
        )

    def _apply_bt_discoverable_tweak(self) -> TweakOutcome:
        try:
            prev = self.backends.bt_radio.get_discoverable()
        except Exception as exc:
            return TweakOutcome("bt_discoverable", "error", str(exc))
        if prev is None:
            return TweakOutcome("bt_discoverable", "skipped", "Bluetooth radio handle unavailable")
        if prev is False:
            return TweakOutcome("bt_discoverable", "unchanged", "inquiry scan already off", previous=False, applied_value=False)
        rec = {
            "kind": "bt_discoverable",
            "name": "bt_discoverable",
            "previous": True,
            "target": False,
            "detail": "inquiry scan True -> False",
        }
        return self._record_and_apply(rec, lambda: self.backends.bt_radio.set_discoverable(False))

    def _apply_disable_2g_wifi(self) -> TweakOutcome:
        if not self.backends.is_admin():
            return TweakOutcome(
                "wifi_2g_protocol",
                "requires_admin",
                "requires an elevated (Administrator) shell; refusing to change NIC property",
            )
        adapter, band = self.backends.wifi_2g.get_active_adapter_and_band()
        if not adapter:
            return TweakOutcome("wifi_2g_protocol", "skipped", "no active Wi-Fi adapter detected")
        if not (band or "").startswith("5"):
            return TweakOutcome(
                "wifi_2g_protocol",
                "skipped",
                f"refusing to disable 2.4 GHz because active Wi-Fi band is {band!r} (not 5 GHz)",
            )
        prev = self.backends.wifi_2g.get_2g_registry_value(adapter)
        if prev is None:
            return TweakOutcome("wifi_2g_protocol", "skipped", f"{adapter} does not expose WifiProtocol_2g")
        if prev == "0":
            return TweakOutcome("wifi_2g_protocol", "unchanged", "WifiProtocol_2g already disabled", previous="0", applied_value="0")
        rec = {
            "kind": "wifi_2g_protocol",
            "name": "wifi_2g_protocol",
            "adapter": adapter,
            "previous": prev,
            "target": "0",
            "detail": f"{adapter} WifiProtocol_2g {prev} -> 0 (brief NIC reset on 5 GHz)",
        }
        return self._record_and_apply(rec, lambda a=adapter: self.backends.wifi_2g.set_2g_registry_value(a, "0"))

    def _close_wlan(self) -> None:
        close = getattr(self.backends.wlan, "close", None)
        if close is not None:
            close()

    def restore(self) -> List[TweakOutcome]:
        if self._restored or not self._records:
            self._restored = True
            self._close_wlan()
            return []
        self._restored = True
        outcomes, failed = _restore_recorded_entries(self._records, self.backends)
        self._records = failed
        self._persist()
        self._close_wlan()
        for o in outcomes:
            self.log(f"[bt-tune] restore {o.name}: {o.status} ({o.detail})")
        return outcomes

    def __enter__(self) -> "BluetoothTuner":
        self.start()
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.restore()
