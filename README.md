<img src="assets/icon.png" width="96" alt="EasyPan icon">

# EasyPan

Bluetooth reverse-tethering that isn't slow. Share your computer's internet with your Android phone over Bluetooth, through a custom Android `VpnService` app plus an RFCOMM daemon built for bad links. The daemon runs on Linux (BlueZ) and Windows (Winsock).

## Requirements

- Computer with a Bluetooth adapter and an internet connection (Wi-Fi or ethernet).
  - Linux: BlueZ and `systemd`. Ubuntu tested; any Pi with Bluetooth works.
  - Windows 10 or 11: Python 3.9+ from [python.org](https://www.python.org/downloads/) (tick "Add python.exe to PATH" during setup), Bluetooth turned on. No extra packages.
- Phone: Android 11+, paired with the computer over Bluetooth.

## Install

**1. Server.**

Linux: clone and run the installer. It installs `python3-dbus` and `bluez`, copies the daemon to `/opt/easypan`, enables `easypan-server.service`, and pins your Bluetooth adapter against USB autosuspend (which otherwise drops the whole link, see Troubleshooting).

```bash
git clone https://github.com/walsoup/easypan.git
cd easypan
sudo ./server/install.sh
```

Doing it by hand: copy `server/` to `/opt/easypan`, copy [server/easypan-server.service](server/easypan-server.service) to `/etc/systemd/system/` (fix `ExecStart` if you used another path), then `systemctl daemon-reload && systemctl enable --now easypan-server.service`. Logs: `journalctl -u easypan-server.service -f`.

Windows: no install step, just download and run. No git? Open the [EasyPan page](https://github.com/walsoup/easypan), click Code → Download ZIP, and extract it. Then open PowerShell in that folder (click the File Explorer address bar, type `powershell`, press Enter) and run:

```powershell
python server\easypan_server.py
```

(With git: `git clone https://github.com/walsoup/easypan.git`, `cd easypan`, then the same command.) Leave the window open; closing it stops the tunnel. Pair the phone first in Settings → Bluetooth & devices → Add device.

**2. App.** Grab `easypan-release.apk` from [Releases](../../releases) (signed, upgrades cleanly). `easypan.apk` is the debug build, fine for a quick try. Or build it: `cd android && ./gradlew :app:assembleDebug` (needs JDK 21, Android SDK, compileSdk 37). Install over USB (`adb install easypan-release.apk`) or beam it over Bluetooth.

**3. Connect.** On the phone, turn OFF the Bluetooth "Internet access" toggle for the computer (in the computer's Bluetooth settings on the phone). The old path fights this tunnel for the same link. Then open EasyPan, tap the computer's name, tap Connect, accept the VPN prompt.

## Why it's faster than Bluetooth PAN

1. **Split TCP.** The phone terminates TCP locally (SYN-ACK in under 1ms) and forwards only raw app bytes over Bluetooth. The laptop opens real TCP sockets over Wi-Fi (BBR, TCP_NODELAY). No IP/TCP headers, ACKs, or handshakes cross Bluetooth, and Wi-Fi loss is recovered locally instead of collapsing the phone's congestion window.
2. **Priority scheduler.** DNS, control frames, and small interactive packets (512B or less) preempt bulk downloads. Server-side backpressure stops Bluetooth bufferbloat.
3. **Racing DNS cache.** In-memory LRU (instant hits) plus parallel `1.1.1.1` / `8.8.8.8` queries on misses.
4. **Streaming compression.** Each connection keeps its compression history, so small replies and uploads shrink too. This only helps unencrypted text; HTTPS and media pass through untouched. Older app or daemon versions fall back to per-frame zlib.
5. **TCP keepalives (60s).** Long-idle chat connections survive NAT timeouts, and silent death turns into a prompt reconnect instead of a stuck "sending...".
6. **Full radio packets.** Android uses 990-byte RFCOMM frames. Under load both ends write exact multiples of that, so no Bluetooth packet goes out half empty.
7. **No QUIC by default.** QUIC (UDP 443) would send its own ACKs and retransmits across Bluetooth and bypass split TCP. The phone refuses it instantly and apps fall back to TCP. Settings → Avoid QUIC turns this off.
8. **UDP relay** (MTU 1420) for calls, games, NTP, with a short queue so bulk UDP cannot build up seconds of lag.

## How it works

```mermaid
flowchart LR
    subgraph Phone["Android phone — android/app (app.walsoup.easypan)"]
        Apps["Phone apps"] --> TUN["TUN interface<br/>10.200.0.2, MTU 1420"]
        TUN --> VPN["EasyPanVpnService<br/>split TCP + TcpFlowManager"]
        VPN --> Proto["EasyPanProtocol<br/>RFCOMM frames, zlib, priority"]
        UI["MainActivity / SettingsScreen<br/>bonded-device picker"] -.-> VPN
    end
    subgraph PC["Computer — server/"]
        Daemon["easypan_server.py<br/>RFCOMM daemon, ch 22"]
        Win["win_rfcomm.py<br/>Windows Winsock + SDP"]
        Daemon --> Sock["Real TCP/UDP sockets<br/>BBR, TCP_NODELAY, DNS cache"]
        Win -.-> Daemon
    end
    Proto -->|"Bluetooth RFCOMM<br/>UUID e7a4b210-…-70616e323030"| Daemon
    Sock --> Net["Wi-Fi / ethernet → internet"]
```

The daemon advertises its UUID on RFCOMM channel 22 (BlueZ on Linux, a Winsock SDP record on Windows). The phone connects, the daemon relays each stream, and the phone kernel sees a normal VPN interface (`10.200.0.2`, MTU 1420).

Demo status: no emulator capture in this pass (`skipped (needs-android-emulator)`). The diagram above reflects the shipping phone/daemon split; `assets/icon.png` is the only bundled product image.

## Notes

- No configuration needed. The app lists your bonded devices; the daemon coexists with A2DP, HFP, and file transfer.
- Brief `Link error … Retrying` lines during a link drop are normal. It recovers on its own.
- UI is built with the drop-in [Linen](design/) Compose design system; see [design/AGENTS.md](design/AGENTS.md) before touching screens.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Link error: read failed …` in a loop, never connects | Phone can't reach the daemon. Linux: check `systemctl status easypan-server.service`. Windows: make sure the server window is still open. Then restart Bluetooth on both ends and retry. |
| Never connects, and the server window (Linux: `journalctl`) shows nothing new when you tap Connect | The phone and computer disagree about an old pairing. On the phone, open Bluetooth settings, forget/remove the computer, then tap Connect again. You can pair them again afterwards. |
| Link drops every few minutes, both sides at once | Linux: USB autosuspend on the BT radio. Re-run `install.sh` (it writes the udev rule). Also keep the phone nearby; `bluetoothctl info <mac>` shows connection state. |
| Messages stall on send but everything else works | Stale NAT mapping on an idle connection. The daemon's 60s keepalives handle this; if it persists, the app reconnects on retry. (Linux: check `journalctl` for session resets.) |
| Old kernel PAN keeps grabbing the link (`bnep0` flapping in `dmesg`) | Phone-side "Internet access" toggle is still on. Turn it off. If you run an old PAN autoconnect service, disable it. |
| Phone can't see the EasyPan service | Linux: `bluetoothctl show` should list the EasyPan UUID (`e7a4b210-4c9d-4e3a-9f12-70616e323030`). If missing, `systemctl restart easypan-server.service`. Windows: the server window should say `Advertised EasyPan SDP record`. If it says SDP failed instead, try connecting anyway. |
| Windows: `Bluetooth radio is off` | Turn Bluetooth on in Settings → Bluetooth & devices, then run `python server\easypan_server.py` again. |

## App saver (opt-in, works inside apps)

Settings → App saver holds the video servers of YouTube, X and Instagram to about 720 kbit/s, so their automatic quality drops and feeds, messages and other apps keep the rest of the link. The computer reads only the server name each connection announces; nothing is decrypted and no certificate is needed. It has no effect if you fix the video quality by hand, and it does not make Bluetooth faster. Host list and rate: `server/app_saver.py`.

## EasyPan Turbo (opt-in browser accelerator)

Bluetooth EDR tops out around ~264 KB/s on encrypted HTTPS bytes. To beat that for web browsing, open `http://10.200.0.1/` in any browser on your phone while connected.

- **How it works:** The PC fetches the HTTPS page, image, or video directly over Wi-Fi/ethernet, strips scripts/trackers/heavy CSS, shrinks images to WebP/AVIF (720px Balanced, 480px Low), and transcodes direct or HLS/DASH videos into low-bitrate fragmented MP4 (~550–650 kbps Balanced 480p, ~280–340 kbps Low 360p) before sending it over Bluetooth.
- **Optional PC tools:** Works with Python stdlib alone for simplified HTML pages. If `ffmpeg` is on PATH, images and videos are transcoded (using Intel QSV hardware encoders when verified working). If Edge or Chrome is installed, you can opt in to headless rendering for JS-only pages. If `yt-dlp` is on PATH, supported video sites can be resolved.
- **Limits:**
  - Works **only inside a web browser** via `http://10.200.0.1/` — it does **not** accelerate native apps (YouTube, Instagram, Play Store, etc.) and does **not** intercept TLS.
  - Exact file downloads and normal tunnel traffic outside Turbo stay byte-exact and cannot exceed the Bluetooth radio rate on incompressible data.
  - Logged-in / cookie-gated pages are out of scope (Turbo never sends or stores cookies).
  - Live-transcoded video supports starting from a chosen timestamp (`Start at (sec)`), not browser byte-range timeline scrubbing. Late jumps in long files are slow, because the PC reads from the beginning.
  - No DRM, no encrypted or byte-range HLS, no live streams, no segmented DASH. HLS streams that keep audio in a separate track play silent.
  - Animated GIFs become still images. Sites that block automated fetches show an error with an "Open original" link.
  - `ffmpeg` and the headless browser process untrusted web content on the PC. Keep them updated. The Linux service runs as root, where Edge/Chrome refuse to start, so JS rendering is unavailable there.

## Speed test (optional)

On the laptop run `python3 server/speedtest.py`, then open `http://<laptop-ip>:8765` from the phone's browser. Warning: it binds `0.0.0.0:8765`, so your whole LAN can reach it while it runs.

## Measure the Bluetooth link (Windows)

These measure the radio itself, without internet, compression or the tunnel. Stop the daemon, start one, then tap Connect in the app. Each takes about 30 seconds.

```
python server/bt_link_bench.py --label before --save before.json
python server/bt_link_bench.py --bt-tune --label tuned --save tuned.json --compare before.json
```

`--bt-tune` pauses Wi-Fi background scans, turns on Wi-Fi streaming mode, stops USB power saving and hides the PC from Bluetooth scans. It puts everything back on exit, or on the next start after a crash. `python server/easypan_server.py --bt-tune` uses the same settings for normal use. The ceiling for Bluetooth Classic with Android's frame size is 2.11 Mbit/s.

## Layout

- `server/easypan_server.py`: RFCOMM daemon (Linux systemd: `easypan-server.service`; Windows: `python server\easypan_server.py`)
- `server/turbo.py`: opt-in PC-side compression/transcoding proxy served at `http://10.200.0.1/`
- `server/win_rfcomm.py`: Windows listener and SDP advertisement
- `server/test_easypan_server.py`: tests, no Bluetooth needed (`cd server`, then `python -m unittest`)
- `server/test_turbo.py`: Turbo unit & end-to-end protocol tests
- `server/bench_turbo.py`: real-world Turbo vs mobile browser byte/video benchmark
- `server/install.sh`: Linux installer, `server/speedtest.py`: local throughput toy
- `android/`: native Kotlin `VpnService` app (`:app`, UI in `app.walsoup.easypan`)
- `design/`: Linen Compose design system (`com.walsoup.linen`)
- `.github/workflows/build-apk.yml`: CI builds the APK on every `v*` tag

## Uninstall

Linux:

```bash
sudo systemctl disable --now easypan-server.service
sudo rm /etc/systemd/system/easypan-server.service /etc/udev/rules.d/81-easypan-bt-no-autosuspend.rules
sudo rm -rf /opt/easypan
```

Windows: stop the server with Ctrl+C. It does not install a service.

## License

MIT, see [LICENSE](LICENSE).
