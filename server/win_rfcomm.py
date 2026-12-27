"""Windows RFCOMM listener for the EasyPan tunnel.

The Android app connects the same way it does on Linux: SDP lookup of
``e7a4b210-4c9d-4e3a-9f12-70616e323030``, then a direct RFCOMM channel-22
fallback. This module binds that channel with Winsock and publishes a
matching SDP record through WSASetService.

Bluetooth sockets on Windows do not support AcceptEx, so accept() runs on
a worker thread. The session code does the same for reads and writes.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import ctypes
import socket
import struct
import sys
import uuid
from ctypes import wintypes
from typing import Callable, Dict, Optional

NS_BTH = 16
BTH_SDP_VERSION = 1
RNRSERVICE_REGISTER = 0
RNRSERVICE_DELETE = 2
_WSAENETDOWN = 10050
_WSAEADDRINUSE = 10048

# Winsock RFCOMM options (Windows 11 SDK ws2bth.h)
SOL_RFCOMM = 0x0003
SO_BTH_MTU = 0x80000007
SO_BTH_MTU_MAX = 0x80000008
SO_BTH_MTU_MIN = 0x8000000A
_SO_BTH_MTU_S32 = ctypes.c_int(SO_BTH_MTU).value  # Python setsockopt/getsockopt takes signed C int
# 3-DH5 (1021B ACL) - L2CAP hdr (4B) - RFCOMM hdr+credit (6B) = 1011B
RFCOMM_MAX_MTU = 1011
DEFAULT_BT_SOCKBUF = 0  # OS default (64 KB); bigger only adds lag behind the priority queue

# Serial Port Profile, L2CAP, RFCOMM, public browse group. Same IDs BlueZ publishes.
_UUID_SPP = 0x1101
_UUID_L2CAP = 0x0100
_UUID_RFCOMM = 0x0003
_UUID_PUBLIC_BROWSE = 0x1002


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", wintypes.BYTE * 8),
    ]


class BTH_SET_SERVICE(ctypes.Structure):
    # ws2bth.h wraps this struct in pshpack1.h. Pointers are packed, so the
    # 64-bit size is 45 bytes, not the 48 ctypes would use without _pack_.
    _pack_ = 1
    _fields_ = [
        ("pSdpVersion", ctypes.POINTER(wintypes.ULONG)),
        ("pRecordHandle", ctypes.POINTER(wintypes.HANDLE)),
        ("fCodService", wintypes.ULONG),
        ("Reserved", wintypes.ULONG * 5),
        ("ulRecordLength", wintypes.ULONG),
        ("pRecord", wintypes.BYTE * 1),
    ]


class BLOB(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.ULONG),
        ("pBlobData", ctypes.POINTER(wintypes.BYTE)),
    ]


class WSAQUERYSETW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("lpszServiceInstanceName", wintypes.LPWSTR),
        ("lpServiceClassId", ctypes.POINTER(GUID)),
        ("lpVersion", ctypes.c_void_p),
        ("lpszComment", wintypes.LPWSTR),
        ("dwNameSpace", wintypes.DWORD),
        ("lpNSProviderId", ctypes.c_void_p),
        ("lpszContext", wintypes.LPWSTR),
        ("dwNumberOfProtocols", wintypes.DWORD),
        ("lpafpProtocols", ctypes.c_void_p),
        ("lpszQueryString", wintypes.LPWSTR),
        ("dwNumberOfCsAddrs", wintypes.DWORD),
        ("lpcsaBuffer", ctypes.c_void_p),
        ("dwOutputFlags", wintypes.DWORD),
        ("lpBlob", ctypes.POINTER(BLOB)),
    ]


def _u8(value: int) -> bytes:
    return bytes((0x08, value & 0xFF))


def _u16(value: int) -> bytes:
    return bytes((0x09,)) + struct.pack(">H", value & 0xFFFF)


def _uuid16(value: int) -> bytes:
    return bytes((0x19,)) + struct.pack(">H", value & 0xFFFF)


def _uuid128(value: str) -> bytes:
    return bytes((0x1C,)) + uuid.UUID(value).bytes


def _text(value: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 255:
        raise ValueError("SDP text attributes are limited to 255 bytes")
    return bytes((0x25, len(raw))) + raw


def _seq(payload: bytes) -> bytes:
    if len(payload) > 255:
        return bytes((0x36,)) + struct.pack(">H", len(payload)) + payload
    return bytes((0x35, len(payload))) + payload


def build_sdp_record(service_uuid: str, channel: int, name: str) -> bytes:
    """SDP record the phone already understands from the Linux daemon.

    Service class list is the EasyPan UUID plus Serial Port (0x1101). The
    protocol list pins RFCOMM to ``channel``. Attribute 0x0006 is the
    language base for the service name; BlueZ's XML omits it and BlueZ fills
    it in, Windows publishes exactly the bytes we hand it.
    """
    service_class = _seq(_uuid128(service_uuid) + _uuid16(_UUID_SPP))
    protocol = _seq(
        _seq(_uuid16(_UUID_L2CAP))
        + _seq(_uuid16(_UUID_RFCOMM) + _u8(channel))
    )
    browse = _seq(_uuid16(_UUID_PUBLIC_BROWSE))
    # 'en', UTF-8 (106), attribute base 0x0100.
    language = _seq(_u16(0x656E) + _u16(0x006A) + _u16(0x0100))
    body = b"".join((
        _u16(0x0001) + service_class,
        _u16(0x0004) + protocol,
        _u16(0x0005) + browse,
        _u16(0x0006) + language,
        _u16(0x0100) + _text(name),
    ))
    return _seq(body)


def _ws2() -> ctypes.WinDLL:
    lib = ctypes.WinDLL("ws2_32", use_last_error=True)
    lib.WSASetServiceW.argtypes = [
        ctypes.POINTER(WSAQUERYSETW),
        ctypes.c_int,
        wintypes.DWORD,
    ]
    lib.WSASetServiceW.restype = ctypes.c_int
    return lib


def _set_service(record: bytes, handle: int, register: bool) -> int:
    # 64-bit SDK size with pack(1). A mismatch means WSASetService would
    # read the SDP bytes from the wrong offset.
    if ctypes.sizeof(ctypes.c_void_p) == 8 and ctypes.sizeof(BTH_SET_SERVICE) != 45:
        raise RuntimeError(
            f"BTH_SET_SERVICE is {ctypes.sizeof(BTH_SET_SERVICE)} bytes, expected 45"
        )
    version = wintypes.ULONG(BTH_SDP_VERSION)
    record_handle = wintypes.HANDLE(handle)
    version_ptr = ctypes.pointer(version)
    handle_ptr = ctypes.pointer(record_handle)

    header = ctypes.sizeof(BTH_SET_SERVICE)
    blob_len = header + len(record) - 1
    raw = (ctypes.c_char * blob_len)()
    service = ctypes.cast(raw, ctypes.POINTER(BTH_SET_SERVICE)).contents
    service.pSdpVersion = version_ptr
    service.pRecordHandle = handle_ptr
    service.fCodService = 0
    service.ulRecordLength = len(record)
    ctypes.memmove(
        ctypes.addressof(service) + BTH_SET_SERVICE.pRecord.offset,
        record,
        len(record),
    )

    blob = BLOB(blob_len, ctypes.cast(raw, ctypes.POINTER(wintypes.BYTE)))
    query = WSAQUERYSETW()
    query.dwSize = ctypes.sizeof(WSAQUERYSETW)
    query.dwNameSpace = NS_BTH
    query.lpBlob = ctypes.pointer(blob)

    op = RNRSERVICE_REGISTER if register else RNRSERVICE_DELETE
    # Keep every pointer target alive until WSASetServiceW returns. The stack
    # writes the SDP handle through pRecordHandle during the call.
    if _ws2().WSASetServiceW(ctypes.byref(query), op, 0) != 0:
        raise ctypes.WinError(ctypes.get_last_error())
    value = record_handle.value
    return int(value or 0)


def register_sdp(record: bytes) -> int:
    return _set_service(record, 0, True)


def unregister_sdp(record: bytes, handle: int) -> None:
    if not handle:
        return
    try:
        _set_service(record, handle, False)
    except OSError:
        pass


def _bind_error(exc: OSError, channel: int) -> OSError:
    code = getattr(exc, "winerror", None)
    if code == _WSAENETDOWN:
        return OSError(
            "Bluetooth radio is off, or the RFCOMM driver is not running. "
            "Turn Bluetooth on in Windows Settings and run EasyPan again."
        )
    if code == _WSAEADDRINUSE:
        return OSError(
            f"RFCOMM channel {channel} is already in use. "
            "Stop the other program listening on it and run EasyPan again."
        )
    return exc


def configure_rfcomm_socket(
    sock: socket.socket,
    *,
    mtu: int = RFCOMM_MAX_MTU,
    sockbuf: int = DEFAULT_BT_SOCKBUF,
    set_mtu: bool = True,
) -> Dict[str, int]:
    """Tune a Windows RFCOMM socket's kernel buffers and requested MTU, then query actuals."""
    info: Dict[str, int] = {}
    if sockbuf > 0:
        for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, int(sockbuf))
            except OSError:
                pass
    is_bt = sys.platform == "win32" and sock.family == getattr(socket, "AF_BLUETOOTH", -1)
    if set_mtu and mtu > 0 and is_bt:
        try:
            sock.setsockopt(SOL_RFCOMM, _SO_BTH_MTU_S32, struct.pack("<I", int(mtu)))
        except OSError:
            pass
    for key, opt in (("so_sndbuf", socket.SO_SNDBUF), ("so_rcvbuf", socket.SO_RCVBUF)):
        try:
            info[key] = int(sock.getsockopt(socket.SOL_SOCKET, opt))
        except OSError:
            pass
    if is_bt:
        try:
            raw = sock.getsockopt(SOL_RFCOMM, _SO_BTH_MTU_S32, 4)
            info["so_bth_mtu"] = int(struct.unpack("<I", raw)[0])
        except OSError:
            pass
    return info


class RfcommListener:
    """One listening RFCOMM socket plus the SDP record that points at it."""

    def __init__(
        self,
        service_uuid: str,
        channel: int,
        service_name: str = "EasyPan Tunnel",
        *,
        mtu: int = RFCOMM_MAX_MTU,
        sockbuf: int = DEFAULT_BT_SOCKBUF,
    ) -> None:
        if sys.platform != "win32":
            raise OSError("The Windows RFCOMM listener only runs on Windows")
        self.service_uuid = service_uuid
        self.channel = channel
        self.service_name = service_name
        self.requested_mtu = int(mtu)
        self.requested_sockbuf = int(sockbuf)
        self.local_address = ""
        self.bound_channel = channel
        self.sdp_error: Optional[BaseException] = None
        self.listener_sock_info: Dict[str, int] = {}
        self.last_client_sock_info: Dict[str, int] = {}
        self._sock: Optional[socket.socket] = None
        self._record = b""
        self._sdp_handle = 0
        self._closed = False
        self._accept_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="easypan-accept"
        )

    def start(self) -> None:
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        try:
            self.listener_sock_info = configure_rfcomm_socket(
                sock,
                mtu=self.requested_mtu,
                sockbuf=self.requested_sockbuf,
                set_mtu=self.requested_mtu > 0,
            )
            sock.bind((socket.BDADDR_ANY, self.channel))
            sock.listen(1)
        except OSError as exc:
            sock.close()
            raise _bind_error(exc, self.channel) from exc

        bound = sock.getsockname()
        if isinstance(bound, tuple) and len(bound) >= 2:
            self.local_address = str(bound[0])
            self.bound_channel = int(bound[1])
        self._sock = sock
        self._record = build_sdp_record(self.service_uuid, self.bound_channel, self.service_name)
        try:
            self._sdp_handle = register_sdp(self._record)
        except OSError as exc:
            # Channel 22 still answers the app's direct-channel fallback.
            self.sdp_error = exc

    async def serve(self, on_client: Callable[[socket.socket, str], None]) -> None:
        if self._sock is None:
            raise OSError("RFCOMM listener is not started")
        loop = asyncio.get_running_loop()
        while not self._closed:
            try:
                client, addr = await loop.run_in_executor(self._accept_pool, self._sock.accept)
            except OSError:
                if self._closed:
                    return
                raise
            # Negotiated MTU is already finalized at accept(); enlarge buffers and query actual MTU.
            self.last_client_sock_info = configure_rfcomm_socket(
                client,
                mtu=0,
                sockbuf=self.requested_sockbuf,
                set_mtu=False,
            )
            peer = addr[0] if isinstance(addr, tuple) and addr else str(addr)
            on_client(client, peer)

    def close(self) -> None:
        already = self._closed
        self._closed = True
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._sdp_handle:
            unregister_sdp(self._record, self._sdp_handle)
            self._sdp_handle = 0
        if not already:
            self._accept_pool.shutdown(wait=False, cancel_futures=True)
