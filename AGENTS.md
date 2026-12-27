# EasyPan — Bluetooth reverse-tethering (Android VpnService + Linux/Windows RFCOMM daemon)

UI is Linen v2 (`design/`, module `:design`, `com.walsoup.linen`) with EasyPan's own dialect. Read `design/AGENTS.md` for the family rules and `android/app/src/main/java/app/walsoup/easypan/DIALECT.md` for this app.

- Wrap the root in `LinenTheme(dialect = EasyPanDialect)`. There is no default dialect.
- Do not import the showcase dialects. Do not rebuild Home from a showcase telemetry study.
- Green on the Connect button is `accent`. The Connected word and the live arrow use the separate live greens in `EasyPanTheme.kt`. Coral is `danger`.
- Syncing `~/side/linen` replaces `design/` only. It must not overwrite `EasyPanDialect` or `DIALECT.md`.

Android `VpnService` plus a Linux BlueZ / Windows Winsock RFCOMM daemon. The phone already speaks the protocol. Windows work belongs in `server/win_rfcomm.py` and the Windows entry of `server/easypan_server.py`.

- Advertise the EasyPan UUID on RFCOMM channel 22. `dbus` and `gi` stay lazy imports so Windows can load the server.
- The Windows listener uses ctypes only. Do not add a Bluetooth package.
- Loopback RFCOMM connect on Windows fails (unreachable). Binding and SDP registration can be checked locally. The accept path needs a real phone.
- Bluetooth is the only link between phone and computer. Do not add Wi-Fi, hotspot, or USB transports.
- Under load, write RFCOMM in multiples of `RFCOMM_MTU` (990). Android's `getMaxTransmitPacketSize()` is 0 for RFCOMM.
- `TCP_CLOSE` queues behind its stream's data. At tier 0 it cuts off the end of downloads.
- If Windows assigns a channel other than 22, the phone's direct-channel fallback breaks. Log that and do not pretend it is fine.
