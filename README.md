# EasyPan — Bluetooth reverse-tethering that isn't slow

Share your computer's internet with your Android phone over Bluetooth. Unlike
kernel Bluetooth PAN (BNEP), this runs a custom **Android `VpnService` app +
Linux Bluetooth RFCOMM daemon** built for bad links.

## Why it's faster than Bluetooth PAN (BNEP)

1. **Split-TCP (performance-enhancing proxy):** the phone terminates TCP
   locally (`SYN-ACK` in <1ms) and forwards only raw application bytes over
   Bluetooth. Your computer opens real TCP sockets over Wi-Fi (BBR +
   `TCP_NODELAY`). Zero IP/TCP headers, zero TCP ACKs and zero 3-way handshakes
   over Bluetooth — and Wi-Fi packet loss is recovered locally instead of
   collapsing the phone's congestion window.
2. **3-tier priority scheduler:** DNS, control frames and small interactive
   packets (≤512B) always preempt bulk downloads. Server-side backpressure
   caps Bluetooth bufferbloat.
3. **Racing local DNS cache:** in-memory LRU cache (0ms hits) + parallel
   `1.1.1.1` / `8.8.8.8` racing on misses.
4. **Selective zlib compression:** compresses payloads >256B when it saves
   >15%, skips already-encrypted media with zero overhead.
5. **Aggressive TCP keepalives (60s):** keeps middlebox NAT mappings alive
   through long-idle chat connections and turns silent death into a prompt
   reconnect instead of a stuck "sending...".
6. **UDP + QUIC relay** (MTU 1420) for calls, HTTP/3 and NTP.

## How it works

```text
phone apps ↔ TUN ↔ VpnService ↔ RFCOMM frames ┐
                                              ↔ bluetooth
Linux daemon ↔ real TCP/UDP ↔ Wi-Fi           ┘
```

The daemon registers a custom BlueZ RFCOMM profile
(`PAN2_UUID`, channel 22). The phone connects, the daemon relays each stream,
and the phone's kernel sees a normal VPN interface (`10.200.0.2`, MTU 1420).

## Requirements

- **Computer:** Linux with BlueZ + a Bluetooth adapter, Wi-Fi/ethernet uplink,
  `systemd`. Tested on Ubuntu; Raspberry Pi OS works (any Pi with Bluetooth).
- **Phone:** Android 11+ (minSdk 30), paired with the computer over Bluetooth.

## Install the server

```bash
git clone https://github.com/walsoup/easypan.git
cd easypan
sudo ./server/install.sh        # PREFIX=/usr/local/easypan to change the target dir
```

This installs `python3-dbus`/`bluez`, copies the daemon to `/opt/easypan`,
enables `easypan-server.service`, and pins your Bluetooth adapter against USB
autosuspend (which otherwise drops the whole link — see Troubleshooting).

Manual equivalent: copy `server/` to e.g. `/opt/easypan`, copy
[server/easypan-server.service](server/easypan-server.service) to
`/etc/systemd/system/` (adjust `ExecStart` if you used another path), then
`systemctl daemon-reload && systemctl enable --now easypan-server.service`.
Logs: `journalctl -u easypan-server.service -f`.

## Install the app

- **Easy:** download `app-debug.apk` from the
  [Releases](../../releases) page (built automatically for every `v*` tag).
  Note: release APKs are debug-signed by throwaway CI keys, so upgrading from
  one release to the next needs an uninstall first (signature mismatch).
- **Or build it:** open `android/` in Android Studio, or
  `cd android && ./gradlew :app:assembleDebug` (needs JDK 21 + Android SDK,
  compileSdk 37). The APK lands at
  `android/app/build/outputs/apk/debug/app-debug.apk`.

Install via USB (`adb install app-debug.apk`) or send it to the phone over
Bluetooth.

## Connect

1. Pair the phone with the computer in Bluetooth settings (if not already).
2. On the phone, turn **OFF** the Bluetooth "Internet access" (PAN) toggle
   for the computer — the old BNEP path fights this tunnel for the same link.
3. Open **tether**, pick the computer, tap **CONNECT**, accept the VPN prompt.

## Speed test (optional)

On the laptop run `python3 server/speedtest.py`, then open
`http://<laptop-ip>:8765` from the phone's browser. Warning: it binds
`0.0.0.0:8765`, so your whole LAN can reach it while it runs.

## Notes

- No configuration needed. The app lists your bonded devices; the daemon
  listens on RFCOMM channel 22 under its own UUID, so it coexists with A2DP,
  HFP and file transfer.
- The daemon auto-reconnects; brief `Link error … Retrying` lines during a
  link drop are normal and recover on their own.
- UI is built with the drop-in [Linen](design/) Compose design system; see
  [design/AGENTS.md](design/AGENTS.md) before touching screens.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Link error: read failed …` in a loop, never connects | Phone can't reach the daemon: `systemctl status easypan-server.service`, check the phone is paired, restart Bluetooth on both ends. The app retries secure → insecure → direct channel automatically. |
| Link drops every few minutes, both sides at once | USB autosuspend on the BT radio. Re-run `install.sh` (it writes the udev rule) or `echo on \| sudo tee /sys/bus/usb/devices/*/power/control` for the BT device. Also keep the phone nearby; check `hcitool lq <mac>` (gone on newer BlueZ — `bluetoothctl info <mac>` shows connection state instead). |
| Messages stall on send but everything else works | Stale NAT mapping on an idle connection. The daemon's 60s keepalives handle this; if it persists, the app reconnects on retry. Check `journalctl` for session resets. |
| Old kernel PAN keeps grabbing the link (`bnep0` flapping in `dmesg`) | Phone-side "Internet access" toggle is still on — turn it off. If you run an old PAN autoconnect service, disable it. |
| Phone can't see the service UUID | `bluetoothctl show` should list the EasyPan vendor UUID (`e7a4b210-4c9d-4e3a-9f12-70616e323030`). If missing, `systemctl restart easypan-server.service`. |

## Layout

- `server/easypan_server.py` — BlueZ RFCOMM daemon (systemd: `easypan-server.service`)
- `server/install.sh` — installer, `server/speedtest.py` — local throughput toy
- `android/` — native Kotlin `VpnService` app (`:app`, UI in `app.walsoup.easypan`)
- `design/` — Linen Compose design system (`com.walsoup.linen`)
- `.github/workflows/build-apk.yml` — CI builds the APK on every `v*` tag

## Uninstall

```bash
sudo systemctl disable --now easypan-server.service
sudo rm /etc/systemd/system/easypan-server.service /etc/udev/rules.d/81-easypan-bt-no-autosuspend.rules
sudo rm -rf /opt/easypan
```

## License

MIT — see [LICENSE](LICENSE).
