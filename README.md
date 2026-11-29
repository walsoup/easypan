<img src="assets/icon.png" width="96" alt="EasyPan icon">

# EasyPan

Bluetooth reverse-tethering that isn't slow. Share your computer's internet with your Android phone over Bluetooth, through a custom Android `VpnService` app plus a Linux Bluetooth RFCOMM daemon built for bad links.

## Requirements

- Computer: Linux with BlueZ, a Bluetooth adapter, Wi-Fi or ethernet, `systemd`. Ubuntu tested; any Pi with Bluetooth works.
- Phone: Android 11+, paired with the computer over Bluetooth.

## Install

**1. Server.** Clone and run the installer. It installs `python3-dbus` and `bluez`, copies the daemon to `/opt/easypan`, enables `easypan-server.service`, and pins your Bluetooth adapter against USB autosuspend (which otherwise drops the whole link, see Troubleshooting).

```bash
git clone https://github.com/walsoup/easypan.git
cd easypan
sudo ./server/install.sh
```

Doing it by hand: copy `server/` to `/opt/easypan`, copy [server/easypan-server.service](server/easypan-server.service) to `/etc/systemd/system/` (fix `ExecStart` if you used another path), then `systemctl daemon-reload && systemctl enable --now easypan-server.service`. Logs: `journalctl -u easypan-server.service -f`.

**2. App.** Grab `easypan-release.apk` from [Releases](../../releases) (signed, upgrades cleanly). `easypan.apk` is the debug build, fine for a quick try. Or build it: `cd android && ./gradlew :app:assembleDebug` (needs JDK 21, Android SDK, compileSdk 37). Install over USB (`adb install easypan-release.apk`) or beam it over Bluetooth.

**3. Connect.** On the phone, turn OFF the Bluetooth "Internet access" (PAN) toggle for the computer. The old BNEP path fights this tunnel for the same link. Then open EasyPan, pick the computer, tap Connect, accept the VPN prompt.

## Why it's faster than Bluetooth PAN

1. **Split TCP.** The phone terminates TCP locally (SYN-ACK in under 1ms) and forwards only raw app bytes over Bluetooth. The laptop opens real TCP sockets over Wi-Fi (BBR, TCP_NODELAY). No IP/TCP headers, ACKs, or handshakes cross Bluetooth, and Wi-Fi loss is recovered locally instead of collapsing the phone's congestion window.
2. **Priority scheduler.** DNS, control frames, and small interactive packets (512B or less) preempt bulk downloads. Server-side backpressure stops Bluetooth bufferbloat.
3. **Racing DNS cache.** In-memory LRU (instant hits) plus parallel `1.1.1.1` / `8.8.8.8` queries on misses.
4. **Selective compression.** Payloads over 256B get zlib when it saves 15% or more. Already-encrypted media passes through untouched.
5. **TCP keepalives (60s).** Long-idle chat connections survive NAT timeouts, and silent death turns into a prompt reconnect instead of a stuck "sending...".
6. **UDP + QUIC relay** (MTU 1420) for calls, HTTP/3, NTP.

## How it works

```text
phone apps ↔ TUN ↔ VpnService ↔ RFCOMM frames ┐
                                              ↔ bluetooth
Linux daemon ↔ real TCP/UDP ↔ Wi-Fi           ┘
```

The daemon registers a custom BlueZ RFCOMM profile under its own UUID on channel 22. The phone connects, the daemon relays each stream, and the phone kernel sees a normal VPN interface (`10.200.0.2`, MTU 1420).

## Notes

- No configuration needed. The app lists your bonded devices; the daemon coexists with A2DP, HFP, and file transfer.
- Brief `Link error … Retrying` lines during a link drop are normal. It recovers on its own.
- UI is built with the drop-in [Linen](design/) Compose design system; see [design/AGENTS.md](design/AGENTS.md) before touching screens.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Link error: read failed …` in a loop, never connects | Phone can't reach the daemon: `systemctl status easypan-server.service`, check the phone is paired, restart Bluetooth on both ends. The app retries secure, then insecure, then direct channel automatically. |
| Link drops every few minutes, both sides at once | USB autosuspend on the BT radio. Re-run `install.sh` (it writes the udev rule). Also keep the phone nearby; `bluetoothctl info <mac>` shows connection state. |
| Messages stall on send but everything else works | Stale NAT mapping on an idle connection. The daemon's 60s keepalives handle this; if it persists, the app reconnects on retry. Check `journalctl` for session resets. |
| Old kernel PAN keeps grabbing the link (`bnep0` flapping in `dmesg`) | Phone-side "Internet access" toggle is still on. Turn it off. If you run an old PAN autoconnect service, disable it. |
| Phone can't see the service UUID | `bluetoothctl show` should list the EasyPan vendor UUID (`e7a4b210-4c9d-4e3a-9f12-70616e323030`). If missing, `systemctl restart easypan-server.service`. |

## Speed test (optional)

On the laptop run `python3 server/speedtest.py`, then open `http://<laptop-ip>:8765` from the phone's browser. Warning: it binds `0.0.0.0:8765`, so your whole LAN can reach it while it runs.

## Layout

- `server/easypan_server.py`: BlueZ RFCOMM daemon (systemd: `easypan-server.service`)
- `server/install.sh`: installer, `server/speedtest.py`: local throughput toy
- `android/`: native Kotlin `VpnService` app (`:app`, UI in `app.walsoup.easypan`)
- `design/`: Linen Compose design system (`com.walsoup.linen`)
- `.github/workflows/build-apk.yml`: CI builds the APK on every `v*` tag

## Uninstall

```bash
sudo systemctl disable --now easypan-server.service
sudo rm /etc/systemd/system/easypan-server.service /etc/udev/rules.d/81-easypan-bt-no-autosuspend.rules
sudo rm -rf /opt/easypan
```

## License

MIT, see [LICENSE](LICENSE).
