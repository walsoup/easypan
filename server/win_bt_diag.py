"""Read-only Windows Bluetooth & Wi-Fi coexistence diagnostics (ctypes only).

Reads whatever the OS Bluetooth stack, WLAN AutoConfig, power plan, and
registry expose so both the daemon and the raw link benchmark can report the
actual radio/link state alongside measured Mbit/s.
"""

from __future__ import annotations

import ctypes
import re
import socket
import struct
import subprocess
import sys
import uuid
from ctypes import wintypes
from typing import Any, Dict, List, Optional, Tuple

# Windows SDK 10.0.26100.0 (ws2bth.h / bthioctl.h / bthdef.h / wlanapi.h)
SOL_RFCOMM = 0x0003
SO_BTH_MTU = 0x80000007
SO_BTH_MTU_MAX = 0x80000008
SO_BTH_MTU_MIN = 0x8000000A
_SO_BTH_MTU_S32 = ctypes.c_int(SO_BTH_MTU).value  # Python socket.getsockopt takes signed C int
RFCOMM_MAX_MTU = 0x03F3  # 1011 bytes: 3-DH5 (1021) - L2CAP (4) - RFCOMM hdr (6)
RFCOMM_MIN_MTU = 0x0017  # 23 bytes

IOCTL_BTH_GET_LOCAL_INFO = 0x00410000
IOCTL_BTH_GET_RADIO_INFO = 0x00410004
IOCTL_BTH_GET_DEVICE_INFO = 0x00410008

BTH_MAX_NAME_SIZE = 248

BDIF_CONNECTED = 0x00000020
BDIF_BR = 0x00004000
BDIF_LE = 0x00008000
BDIF_LE_CONNECTED = 0x01000000
BDIF_BR_SECURE_CONNECTION_PAIRED = 0x04000000

WLAN_INTF_OPCODE_AUTOCONF_ENABLED = 1
WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED = 2
WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE = 3
WLAN_INTF_OPCODE_CHANNEL_NUMBER = 8
WLAN_INTF_OPCODE_RSSI = 0x10000102

USB_SUBGROUP_GUID = "2a737441-1930-4402-8d77-b2bebba308a3"
USB_SELECTIVE_SUSPEND_GUID = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"

LMP_VERSIONS = {
    0: "1.0b",
    1: "1.1",
    2: "1.2",
    3: "2.0+EDR",
    4: "2.1+EDR",
    5: "3.0+HS",
    6: "4.0",
    7: "4.1",
    8: "4.2",
    9: "5.0",
    10: "5.1",
    11: "5.2",
    12: "5.3",
    13: "5.4",
    14: "6.0",
    15: "6.1",
    16: "7.0",
}

MANUFACTURERS = {
    0x0002: "Intel",
    0x000A: "Qualcomm/CSR",
    0x000F: "Broadcom",
    0x001D: "Qualcomm",
    0x0046: "MediaTek",
    0x004C: "Apple",
    0x005D: "Realtek",
    0x0075: "Samsung",
    0x00E0: "Google",
}

# Bluetooth Core Spec Vol 2, Part C, Section 3.3 (LMP Feature Mask, page 0)
_LMP_FEATURE_BITS: Tuple[Tuple[int, int, str], ...] = (
    (0, 0, "3_slot"),
    (0, 1, "5_slot"),
    (0, 2, "encryption"),
    (0, 5, "role_switch"),
    (0, 6, "hold_mode"),
    (0, 7, "sniff_mode"),
    (3, 1, "edr_acl_2m"),
    (3, 2, "edr_acl_3m"),
    (4, 3, "afh_capable_peripheral"),
    (4, 4, "afh_classification_peripheral"),
    (4, 5, "bredr_not_supported"),
    (4, 6, "le_supported"),
    (4, 7, "edr_3_slot"),
    (5, 0, "edr_5_slot"),
    (5, 1, "sniff_subrating"),
    (5, 3, "afh_capable_central"),
    (5, 4, "afh_classification_central"),
    (6, 1, "simultaneous_le_bredr"),
    (6, 3, "ssp"),
    (6, 6, "non_flushable_pbf"),
    (7, 2, "enhanced_power_control"),
    (7, 7, "extended_features"),
)


def format_bth_addr(addr: int) -> str:
    return ":".join(f"{(addr >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))


def parse_bth_addr(mac: str) -> int:
    clean = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(clean) != 12:
        raise ValueError(f"Invalid Bluetooth MAC address: {mac!r}")
    return int(clean, 16)


def decode_lmp_features(mask: int) -> Dict[str, Any]:
    """Decode a 64-bit little-endian Bluetooth LMP page-0 feature mask."""
    raw = struct.pack("<Q", mask & 0xFFFFFFFFFFFFFFFF)
    flags = {name: bool(raw[byte_idx] & (1 << bit_idx)) for byte_idx, bit_idx, name in _LMP_FEATURE_BITS}
    supports_3dh5 = flags["edr_acl_3m"] and flags["edr_5_slot"]
    supports_2dh5 = flags["edr_acl_2m"] and flags["edr_5_slot"]
    return {
        "raw_hex": f"0x{mask:016X}",
        "supports_3dh5": supports_3dh5,
        "supports_2dh5": supports_2dh5,
        "flags": flags,
    }


def theoretical_3dh5_ceiling_mbps(rfcomm_mtu: int = 990) -> Dict[str, float]:
    """Exact Bluetooth BR/EDR 3-DH5 one-way asymmetric ceiling math."""
    # 5 forward slots + 1 reverse ACK/NULL slot = 6 * 625 us = 3.75 ms
    slot_cycle_s = 6 * 0.000625
    acl_payload_bytes = 1021
    l2cap_payload_bytes = 1017  # 1021 - 4B L2CAP header
    max_rfcomm_single_pkt = 1011  # 1017 - 6B RFCOMM UIH header with credit
    if rfcomm_mtu <= 0:
        rfcomm_mtu = 990
    if rfcomm_mtu <= max_rfcomm_single_pkt:
        # One RFCOMM frame rides inside one 3-DH5 baseband packet.
        rfcomm_mbps = (rfcomm_mtu * 8) / (slot_cycle_s * 1_000_000)
    else:
        # Multi-packet L2CAP segmentation: 10 bytes framing per RFCOMM frame.
        wire_bytes = rfcomm_mtu + 10
        pkts = (wire_bytes + acl_payload_bytes - 1) // acl_payload_bytes
        rfcomm_mbps = (rfcomm_mtu * 8) / (pkts * slot_cycle_s * 1_000_000)
    return {
        "baseband_acl_mbps": round((acl_payload_bytes * 8) / (slot_cycle_s * 1_000_000), 4),
        "l2cap_mbps": round((l2cap_payload_bytes * 8) / (slot_cycle_s * 1_000_000), 4),
        "rfcomm_1011_mbps": round((max_rfcomm_single_pkt * 8) / (slot_cycle_s * 1_000_000), 4),
        "rfcomm_effective_mbps": round(rfcomm_mbps, 4),
        "rfcomm_mtu": float(rfcomm_mtu),
    }


def inspect_rfcomm_socket(sock: Optional[socket.socket]) -> Dict[str, Any]:
    """Query live Winsock RFCOMM MTU and kernel socket buffer sizes."""
    out: Dict[str, Any] = {}
    if sock is None:
        return out
    for opt_name, opt in (("so_sndbuf", socket.SO_SNDBUF), ("so_rcvbuf", socket.SO_RCVBUF)):
        try:
            out[opt_name] = int(sock.getsockopt(socket.SOL_SOCKET, opt))
        except OSError:
            pass
    if sys.platform == "win32" and sock.family == getattr(socket, "AF_BLUETOOTH", -1):
        try:
            raw = sock.getsockopt(SOL_RFCOMM, _SO_BTH_MTU_S32, 4)
            out["so_bth_mtu"] = int(struct.unpack("<I", raw)[0])
        except OSError as exc:
            out["so_bth_mtu_error"] = str(exc)
    return out


# --- Windows ctypes structures (verified against Windows 11 26100 SDK) ---

if sys.platform == "win32":
    class _BLUETOOTH_FIND_RADIO_PARAMS(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD)]

    class _BLUETOOTH_RADIO_INFO(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("address", ctypes.c_uint64),
            ("szName", wintypes.WCHAR * BTH_MAX_NAME_SIZE),
            ("ulClassofDevice", wintypes.ULONG),
            ("lmpSubversion", wintypes.USHORT),
            ("manufacturer", wintypes.USHORT),
        ]

    class _BTH_DEVICE_INFO(ctypes.Structure):
        _pack_ = 1
        _fields_ = [
            ("flags", wintypes.ULONG),
            ("address", ctypes.c_uint64),
            ("classOfDevice", wintypes.ULONG),
            ("name", ctypes.c_char * BTH_MAX_NAME_SIZE),
        ]

    class _BTH_RADIO_INFO(ctypes.Structure):
        _pack_ = 1
        _fields_ = [
            ("lmpSupportedFeatures", ctypes.c_uint64),
            ("mfg", wintypes.USHORT),
            ("lmpSubversion", wintypes.USHORT),
            ("lmpVersion", ctypes.c_ubyte),
        ]

    class _BTH_LOCAL_RADIO_INFO(ctypes.Structure):
        _pack_ = 1
        _fields_ = [
            ("localInfo", _BTH_DEVICE_INFO),
            ("flags", wintypes.ULONG),
            ("hciRevision", wintypes.USHORT),
            ("hciVersion", ctypes.c_ubyte),
            ("radioInfo", _BTH_RADIO_INFO),
        ]

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", wintypes.BYTE * 8),
        ]

        def to_uuid(self) -> str:
            return str(uuid.UUID(bytes_le=bytes(self)))

    class _WLAN_INTERFACE_INFO(ctypes.Structure):
        _fields_ = [
            ("InterfaceGuid", _GUID),
            ("strInterfaceDescription", wintypes.WCHAR * 256),
            ("isState", wintypes.DWORD),
        ]

    class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
        _fields_ = [
            ("dwNumberOfItems", wintypes.DWORD),
            ("dwIndex", wintypes.DWORD),
            ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1),
        ]


def _probe_live_bt_radio(peer_mac: Optional[str] = None) -> Dict[str, Any]:
    if sys.platform != "win32":
        return {"available": False, "reason": "non-windows"}
    bth = ctypes.WinDLL("BluetoothAPIs.dll", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)

    bth.BluetoothFindFirstRadio.argtypes = [
        ctypes.POINTER(_BLUETOOTH_FIND_RADIO_PARAMS),
        ctypes.POINTER(wintypes.HANDLE),
    ]
    bth.BluetoothFindFirstRadio.restype = wintypes.HANDLE
    bth.BluetoothFindRadioClose.argtypes = [wintypes.HANDLE]
    bth.BluetoothFindRadioClose.restype = wintypes.BOOL
    bth.BluetoothGetRadioInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_BLUETOOTH_RADIO_INFO)]
    bth.BluetoothGetRadioInfo.restype = wintypes.DWORD
    bth.BluetoothIsDiscoverable.argtypes = [wintypes.HANDLE]
    bth.BluetoothIsDiscoverable.restype = wintypes.BOOL
    bth.BluetoothIsConnectable.argtypes = [wintypes.HANDLE]
    bth.BluetoothIsConnectable.restype = wintypes.BOOL

    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    params = _BLUETOOTH_FIND_RADIO_PARAMS(ctypes.sizeof(_BLUETOOTH_FIND_RADIO_PARAMS))
    h_radio = wintypes.HANDLE()
    h_find = bth.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(h_radio))
    if not h_find:
        err = ctypes.get_last_error()
        return {
            "available": False,
            "reason": f"No active Windows Bluetooth radio handle (winerror={err}; radio may be switched off)",
        }

    result: Dict[str, Any] = {"available": True, "source": "live_ioctl"}
    try:
        info = _BLUETOOTH_RADIO_INFO()
        info.dwSize = ctypes.sizeof(_BLUETOOTH_RADIO_INFO)
        if bth.BluetoothGetRadioInfo(h_radio, ctypes.byref(info)) == 0:
            result["name"] = info.szName
            result["mac"] = format_bth_addr(info.address)
            result["manufacturer_id"] = info.manufacturer
            result["manufacturer"] = MANUFACTURERS.get(info.manufacturer, f"0x{info.manufacturer:04X}")
            result["lmp_subversion"] = f"0x{info.lmpSubversion:04X}"
        result["discoverable_inquiry_scan"] = bool(bth.BluetoothIsDiscoverable(h_radio))
        result["connectable_page_scan"] = bool(bth.BluetoothIsConnectable(h_radio))

        # IOCTL_BTH_GET_LOCAL_INFO
        local = _BTH_LOCAL_RADIO_INFO()
        returned = wintypes.DWORD(0)
        if k32.DeviceIoControl(
            h_radio, IOCTL_BTH_GET_LOCAL_INFO, None, 0,
            ctypes.byref(local), ctypes.sizeof(local), ctypes.byref(returned), None,
        ):
            ri = local.radioInfo
            result["hci_version"] = int(local.hciVersion)
            result["hci_spec"] = LMP_VERSIONS.get(int(local.hciVersion), f"ver-{local.hciVersion}")
            result["hci_revision"] = f"0x{local.hciRevision:04X}"
            result["lmp_version"] = int(ri.lmpVersion)
            result["lmp_spec"] = LMP_VERSIONS.get(int(ri.lmpVersion), f"ver-{ri.lmpVersion}")
            result["lmp_subversion"] = f"0x{ri.lmpSubversion:04X}"
            result["manufacturer_id"] = int(ri.mfg)
            result["manufacturer"] = MANUFACTURERS.get(int(ri.mfg), f"0x{ri.mfg:04X}")
            result["lmp_features"] = decode_lmp_features(int(ri.lmpSupportedFeatures))

        # IOCTL_BTH_GET_DEVICE_INFO — find connected & competing devices
        buf_size = 4 + ctypes.sizeof(_BTH_DEVICE_INFO) * 64
        buf = (ctypes.c_ubyte * buf_size)()
        ret_dev = wintypes.DWORD(0)
        if k32.DeviceIoControl(
            h_radio, IOCTL_BTH_GET_DEVICE_INFO, None, 0,
            buf, buf_size, ctypes.byref(ret_dev), None,
        ) and ret_dev.value >= 4:
            count = struct.unpack_from("<I", buf, 0)[0]
            connected_devices: List[Dict[str, Any]] = []
            entry_sz = ctypes.sizeof(_BTH_DEVICE_INFO)
            max_entries = (ret_dev.value - 4) // entry_sz
            for idx in range(min(count, max_entries)):
                dev = _BTH_DEVICE_INFO.from_buffer_copy(bytes(buf[4 + idx * entry_sz : 4 + (idx + 1) * entry_sz]))
                is_br_conn = bool(dev.flags & BDIF_CONNECTED)
                is_le_conn = bool(dev.flags & BDIF_LE_CONNECTED)
                if is_br_conn or is_le_conn:
                    connected_devices.append({
                        "mac": format_bth_addr(dev.address),
                        "name": dev.name.split(b"\x00", 1)[0].decode("utf-8", "replace"),
                        "br_connected": is_br_conn,
                        "le_connected": is_le_conn,
                        "secure_connections": bool(dev.flags & BDIF_BR_SECURE_CONNECTION_PAIRED),
                    })
            result["connected_devices"] = connected_devices

        # IOCTL_BTH_GET_RADIO_INFO for specific peer
        if peer_mac:
            try:
                peer_addr = ctypes.c_uint64(parse_bth_addr(peer_mac))
                peer_ri = _BTH_RADIO_INFO()
                ret_peer = wintypes.DWORD(0)
                if k32.DeviceIoControl(
                    h_radio, IOCTL_BTH_GET_RADIO_INFO,
                    ctypes.byref(peer_addr), ctypes.sizeof(peer_addr),
                    ctypes.byref(peer_ri), ctypes.sizeof(peer_ri),
                    ctypes.byref(ret_peer), None,
                ):
                    result["peer_live"] = {
                        "mac": peer_mac.upper(),
                        "manufacturer_id": int(peer_ri.mfg),
                        "manufacturer": MANUFACTURERS.get(int(peer_ri.mfg), f"0x{peer_ri.mfg:04X}"),
                        "lmp_version": int(peer_ri.lmpVersion),
                        "lmp_spec": LMP_VERSIONS.get(int(peer_ri.lmpVersion), f"ver-{peer_ri.lmpVersion}"),
                        "lmp_subversion": f"0x{peer_ri.lmpSubversion:04X}",
                        "lmp_features": decode_lmp_features(int(peer_ri.lmpSupportedFeatures)),
                    }
            except ValueError:
                pass
    finally:
        k32.CloseHandle(h_radio)
        bth.BluetoothFindRadioClose(h_find)
    return result


def _probe_registry_bt_devices(peer_mac: Optional[str] = None) -> List[Dict[str, Any]]:
    """Read cached BTHPORT peer LMP metadata from HKLM (works even when BT is off)."""
    if sys.platform != "win32":
        return []
    import winreg

    out: List[Dict[str, Any]] = []
    target_hex = re.sub(r"[^0-9a-f]", "", (peer_mac or "").lower())
    base = r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                if target_hex and sub.lower() != target_hex:
                    continue
                try:
                    with winreg.OpenKey(root, sub) as dk:
                        def _val(name: str, default: Any = None) -> Any:
                            try:
                                v, _ = winreg.QueryValueEx(dk, name)
                                return v
                            except OSError:
                                return default
                        lmp_feat = int(_val("LMPFeatures", 0) or 0)
                        lmp_ver = int(_val("LmpVersion", 0) or 0)
                        mfg = int(_val("ManufacturerId", 0) or 0)
                        name_raw = _val("Name", b"")
                        if isinstance(name_raw, bytes):
                            name = name_raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
                        else:
                            name = str(name_raw or "")
                        if not name and not lmp_feat and not lmp_ver:
                            continue
                        mac_fmt = ":".join(sub[i : i + 2].upper() for i in range(0, min(12, len(sub)), 2))
                        entry: Dict[str, Any] = {
                            "mac": mac_fmt,
                            "name": name,
                            "manufacturer_id": mfg,
                            "manufacturer": MANUFACTURERS.get(mfg, f"0x{mfg:04X}"),
                            "lmp_version": lmp_ver,
                            "lmp_spec": LMP_VERSIONS.get(lmp_ver, f"ver-{lmp_ver}"),
                            "lmp_subversion": f"0x{int(_val('LmpSubversion', 0) or 0):04X}",
                            "source": "cached_registry",
                        }
                        if lmp_feat:
                            entry["lmp_features"] = decode_lmp_features(lmp_feat)
                        out.append(entry)
                except OSError:
                    continue
    except OSError:
        pass
    return out


def probe_wlan_state() -> List[Dict[str, Any]]:
    """Query Windows WLAN AutoConfig live state via wlanapi.dll + netsh."""
    if sys.platform != "win32":
        return []
    interfaces: List[Dict[str, Any]] = []
    wlan = ctypes.WinDLL("wlanapi.dll", use_last_error=True)
    neg_ver = wintypes.DWORD(0)
    handle = wintypes.HANDLE()
    if wlan.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(handle)) != 0:
        return interfaces
    try:
        plist = ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)()
        if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(plist)) != 0 or not plist:
            return interfaces
        try:
            count = plist.contents.dwNumberOfItems
            arr_type = _WLAN_INTERFACE_INFO * count
            arr = ctypes.cast(ctypes.byref(plist.contents.InterfaceInfo), ctypes.POINTER(arr_type)).contents
            for i in range(count):
                info = arr[i]
                item: Dict[str, Any] = {
                    "guid": info.InterfaceGuid.to_uuid(),
                    "description": info.strInterfaceDescription,
                    "state": int(info.isState),
                }
                for key, opcode in (
                    ("autoconf_enabled", WLAN_INTF_OPCODE_AUTOCONF_ENABLED),
                    ("background_scan_enabled", WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED),
                    ("media_streaming_mode", WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE),
                    ("channel_number", WLAN_INTF_OPCODE_CHANNEL_NUMBER),
                    ("rssi_dbm", WLAN_INTF_OPCODE_RSSI),
                ):
                    dsize = wintypes.DWORD(0)
                    pdata = ctypes.c_void_p()
                    vtype = wintypes.DWORD(0)
                    rc = wlan.WlanQueryInterface(
                        handle, ctypes.byref(info.InterfaceGuid), opcode, None,
                        ctypes.byref(dsize), ctypes.byref(pdata), ctypes.byref(vtype),
                    )
                    if rc == 0 and pdata and dsize.value >= 4:
                        if key == "rssi_dbm":
                            val: Any = int(ctypes.cast(pdata, ctypes.POINTER(ctypes.c_long)).contents.value)
                        elif key == "channel_number":
                            val = int(ctypes.cast(pdata, ctypes.POINTER(wintypes.DWORD)).contents.value)
                        else:
                            val = bool(ctypes.cast(pdata, ctypes.POINTER(wintypes.DWORD)).contents.value)
                        item[key] = val
                        wlan.WlanFreeMemory(pdata)
                interfaces.append(item)
        finally:
            wlan.WlanFreeMemory(plist)
    finally:
        wlan.WlanCloseHandle(handle, None)

    # Enrich with band / link rate from netsh wlan show interfaces (read-only)
    try:
        proc = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, text=True, timeout=4, check=False,
        )
        if proc.returncode == 0:
            cur_guid = ""
            netsh_by_guid: Dict[str, Dict[str, str]] = {}
            for line in proc.stdout.splitlines():
                if ":" not in line:
                    continue
                k, v = [p.strip() for p in line.split(":", 1)]
                kl = k.lower()
                if kl == "guid":
                    cur_guid = v.lower()
                    netsh_by_guid.setdefault(cur_guid, {})
                elif cur_guid:
                    if kl in ("name", "band", "channel", "radio type", "receive rate (mbps)", "transmit rate (mbps)", "state"):
                        netsh_by_guid[cur_guid][kl] = v
            for item in interfaces:
                extra = netsh_by_guid.get(item["guid"].lower(), {})
                if extra:
                    item["adapter_name"] = extra.get("name", "")
                    item["band"] = extra.get("band", "")
                    item["radio_type"] = extra.get("radio type", "")
                    item["rx_rate_mbps"] = extra.get("receive rate (mbps)", "")
                    item["tx_rate_mbps"] = extra.get("transmit rate (mbps)", "")
    except Exception:
        pass
    return interfaces


def probe_usb_selective_suspend() -> Dict[str, Any]:
    """Read active power scheme USB Selective Suspend AC/DC settings."""
    if sys.platform != "win32":
        return {}
    out: Dict[str, Any] = {}
    try:
        p1 = subprocess.run(["powercfg", "/getactivescheme"], capture_output=True, text=True, timeout=4, check=False)
        m = re.search(r"([0-9a-fA-F-]{36})", p1.stdout)
        if m:
            out["scheme_guid"] = m.group(1).lower()
        p2 = subprocess.run(
            ["powercfg", "/query", "SCHEME_CURRENT", USB_SUBGROUP_GUID, USB_SELECTIVE_SUSPEND_GUID],
            capture_output=True, text=True, timeout=4, check=False,
        )
        mac = re.search(r"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", p2.stdout)
        mdc = re.search(r"Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)", p2.stdout)
        if mac:
            out["ac_enabled"] = bool(int(mac.group(1), 16))
        if mdc:
            out["dc_enabled"] = bool(int(mdc.group(1), 16))
    except Exception as exc:
        out["error"] = str(exc)
    return out


def collect_diagnostics(
    peer_mac: Optional[str] = None,
    rfcomm_sock: Optional[socket.socket] = None,
) -> Dict[str, Any]:
    """Collect a complete snapshot of readable Bluetooth, Wi-Fi, and USB link state."""
    bt_live = _probe_live_bt_radio(peer_mac=peer_mac)
    sock_info = inspect_rfcomm_socket(rfcomm_sock)
    mtu = int(sock_info.get("so_bth_mtu") or 990)
    wlan = probe_wlan_state()
    usb_ss = probe_usb_selective_suspend()
    cached_peers = _probe_registry_bt_devices(peer_mac=peer_mac)

    warnings: List[str] = []
    for w in wlan:
        if w.get("band", "").startswith("2.4"):
            warnings.append(
                f"Wi-Fi '{w.get('adapter_name') or w.get('description')}' is on 2.4 GHz (channel {w.get('channel_number')}); "
                "shares 2.4 GHz radio/TDM directly with Bluetooth — switch router to 5 GHz if possible."
            )
        if w.get("background_scan_enabled") is True:
            warnings.append("Wi-Fi background scanning is ON (periodically sweeps 2.4 GHz channels and interrupts BT).")
        if w.get("media_streaming_mode") is False:
            warnings.append("Wi-Fi media streaming mode is OFF.")
    if usb_ss.get("ac_enabled") or usb_ss.get("dc_enabled"):
        warnings.append("USB Selective Suspend is ENABLED in active power plan (can suspend USB BT controller).")
    if bt_live.get("discoverable_inquiry_scan"):
        warnings.append("Bluetooth Discoverability (Inquiry Scan) is ON (steals baseband scan slots).")
    connected = bt_live.get("connected_devices") or []
    peer_norm = (peer_mac or "").upper()
    competing = [d for d in connected if d.get("mac", "").upper() != peer_norm]
    if competing:
        names = ", ".join(f"{d.get('name') or d.get('mac')} ({'LE' if d.get('le_connected') else 'BR'})" for d in competing)
        warnings.append(f"Competing connected Bluetooth devices sharing the radio: {names}.")

    return {
        "platform": sys.platform,
        "bluetooth_live": bt_live,
        "bluetooth_cached_peers": cached_peers,
        "rfcomm_socket": sock_info,
        "theoretical_3dh5": theoretical_3dh5_ceiling_mbps(mtu),
        "wlan": wlan,
        "usb_selective_suspend": usb_ss,
        "warnings": warnings,
    }


def format_diagnostics(diag: Dict[str, Any]) -> str:
    """Render diagnostics dict as a compact human-readable report."""
    lines: List[str] = ["=== EasyPan Link & Radio Diagnostics ==="]
    bt = diag.get("bluetooth_live", {})
    if bt.get("available"):
        lmp = bt.get("lmp_features", {})
        lines.append(
            f"Local BT : {bt.get('name', '?')} ({bt.get('mac', '?')}) "
            f"mfg={bt.get('manufacturer', '?')} HCI={bt.get('hci_spec', '?')} "
            f"LMP={bt.get('lmp_spec', '?')} ({bt.get('lmp_subversion', '?')}) "
            f"3-DH5={'YES' if lmp.get('supports_3dh5') else 'NO'}"
        )
        lines.append(
            f"BT Scans : discoverable(inquiry)={bt.get('discoverable_inquiry_scan')} "
            f"connectable(page)={bt.get('connectable_page_scan')}"
        )
        if bt.get("peer_live"):
            p = bt["peer_live"]
            plmp = p.get("lmp_features", {})
            lines.append(
                f"Peer BT  : {p.get('mac')} mfg={p.get('manufacturer')} "
                f"LMP={p.get('lmp_spec')} ({p.get('lmp_subversion')}) "
                f"3-DH5={'YES' if plmp.get('supports_3dh5') else 'NO'}"
            )
        if bt.get("connected_devices"):
            devs = ", ".join(
                f"{d.get('name') or d.get('mac')}[{'BR' if d.get('br_connected') else ''}{'+LE' if d.get('le_connected') else ''}]"
                for d in bt["connected_devices"]
            )
            lines.append(f"Active BT: {devs}")
    else:
        lines.append(f"Local BT : unavailable ({bt.get('reason', 'unknown')})")

    sock = diag.get("rfcomm_socket") or {}
    if sock:
        lines.append(
            f"RFCOMM   : SO_BTH_MTU={sock.get('so_bth_mtu', 'n/a')} "
            f"SO_SNDBUF={sock.get('so_sndbuf', 'n/a')} SO_RCVBUF={sock.get('so_rcvbuf', 'n/a')}"
        )

    th = diag.get("theoretical_3dh5") or {}
    if th:
        lines.append(
            f"3-DH5 Cap: baseband={th.get('baseband_acl_mbps')} Mbit/s, "
            f"RFCOMM@{int(th.get('rfcomm_mtu', 990))}B={th.get('rfcomm_effective_mbps')} Mbit/s "
            f"(RFCOMM@1011B={th.get('rfcomm_1011_mbps')} Mbit/s)"
        )

    for w in diag.get("wlan") or []:
        lines.append(
            f"Wi-Fi    : {w.get('adapter_name') or w.get('description')} "
            f"band={w.get('band') or '?'} ch={w.get('channel_number', '?')} "
            f"bg_scan={w.get('background_scan_enabled')} media_stream={w.get('media_streaming_mode')}"
        )

    uss = diag.get("usb_selective_suspend") or {}
    if uss:
        lines.append(
            f"USB Susp : AC={uss.get('ac_enabled')} DC={uss.get('dc_enabled')} "
            f"(scheme={uss.get('scheme_guid', '?')})"
        )

    if diag.get("warnings"):
        lines.append("Warnings :")
        for warn in diag["warnings"]:
            lines.append(f"  - {warn}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_diagnostics(collect_diagnostics()))
