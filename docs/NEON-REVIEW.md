# Neon review pack — tether (PAN 2.0 Turbo) repo

Date: 2026-11-29. Commit `fc37afb` ("Initial public release"), branch `main`, clean tree.
Purpose: pre-publish review of the repo's **README accuracy** and **structure/safety**
before this goes public on GitHub. Author: Walid Elonok. License: MIT.

## 1. Repo structure

```text
pan2/
├── README.md                        # public readme (full text in §3 below)
├── LICENSE                          # MIT © 2026 Walid Elonok
├── .gitignore                         # apk, build/, .gradle, local.properties, __pycache__, .idea
├── AGENTS.md                          # agent note: UI lives in Linen, see design/AGENTS.md
├── pan2.apk                           # UNTRACKED local build (gitignored), 31MB
├── .github/workflows/build-apk.yml    # CI: JDK 21 + SDK 37 → assembleDebug → artifact + Release on v* tags
├── server/
│   ├── pan2_server.py                 # BlueZ RFCOMM daemon (~800 lines, the product)
│   ├── pan2-server.service            # systemd unit, ExecStart=/opt/pan2/server/pan2_server.py
│   ├── install.sh                     # installer: apt/dnf/pacman deps → /opt/pan2 → unit → udev rule → enable+start
│   └── speedtest.py                   # local throughput toy (HTTP on 0.0.0.0:8765)
├── android/                           # Gradle project "PAN2" (AGP 9.4.1, Kotlin 2.4.21, Gradle 9.7)
│   ├── settings.gradle.kts            # includes :app + :design (design/ is a sibling dir)
│   ├── build.gradle.kts               # plugin versions, apply false
│   ├── gradlew + gradle/wrapper/      # wrapper jar committed (standard)
│   ├── local.properties               # UNTRACKED+IGNORED (holds your local sdk.dir)
│   └── app/
│       ├── build.gradle.kts           # compileSdk 37, minSdk 30, targetSdk 36
│       └── src/main/
│           ├── AndroidManifest.xml    # icon=@mipmap/ic_launcher, VpnService + FGS specialUse
│           ├── java/app/pan2/
│           │   ├── Pan2VpnService.kt  # TUN + RFCOMM session loop, reconnect, watchdog
│           │   ├── TcpFlowManager.kt  # split-TCP termination, windowing, OOM guard
│           │   ├── MainActivity.kt    # Compose screen: hero card, 2x2 stats, log, action button
│           │   ├── Pan2Protocol.kt    # frame codec (type/flags/stream/len), zlib, priority writer
│           │   ├── Pan2Theme.kt       # app palette override fed into LinenTheme
│           │   └── IpPacketUtils.kt   # IPv4/TCP/UDP build + checksums
│           └── res/
│               ├── drawable/ic_pan2.xml                # legacy full-color icon (now unreferenced)
│               ├── drawable/ic_launcher_{background,foreground}.xml
│               ├── drawable/ic_pan2_notif.xml          # alpha-only status-bar icon
│               ├── mipmap-anydpi-v26/ic_launcher.xml  # adaptive icon + monochrome
│               └── values/strings.xml                 # app_name=tether
└── design/                            # Linen Compose design system (com.walsoup.linen)
    ├── AGENTS.md + README.md + tokens.json
    └── src/main/.../linen/{Audio,Colors,Controls,Lines,Structure,Theme,Type}.kt
```

Verified clean: `pan2.apk`, `android/**build/`, `.gradle/`, `local.properties`,
`android/.kotlin/`, `__pycache__` are all untracked and ignored. 42 files tracked.

## 2. Environment facts (verify claims against these)

- Daemon runs as `pan2-server.service`, profile UUID
  `e7a4b210-4c9d-4e3a-9f12-70616e323030`, RFCOMM channel 22, TUN `10.200.0.2`/MTU 1420.
- App compileSdk 37 / minSdk 30 (Android 11+) / JDK 21 — CI must match.
- `install.sh` defaults to `/opt/pan2`, needs systemd + BlueZ; supports apt/dnf/pacman.
- No secrets in repo: no tokens, no keystores, no passwords. Only machine-specific
  strings are `device?.name ?: "laptop"` / default hostname fallbacks (generic words).

## 3. README.md (as committed)

> # tether (PAN 2.0 Turbo) — Bluetooth reverse-tethering that isn't slow
>
> Share your computer's internet with your Android phone over Bluetooth. Unlike
> kernel Bluetooth PAN (BNEP), this runs a custom **Android `VpnService` app +
> Linux Bluetooth RFCOMM daemon** built for bad links.
>
> ## Why it's faster than Bluetooth PAN (BNEP)
>
> 1. **Split-TCP (performance-enhancing proxy):** the phone terminates TCP
>    locally (`SYN-ACK` in <1ms) and forwards only raw application bytes over
>    Bluetooth. Your computer opens real TCP sockets over Wi-Fi (BBR +
>    `TCP_NODELAY`). Zero IP/TCP headers, zero TCP ACKs and zero 3-way handshakes
>    over Bluetooth — and Wi-Fi packet loss is recovered locally instead of
>    collapsing the phone's congestion window.
> 2. **3-tier priority scheduler:** DNS, control frames and small interactive
>    packets (≤512B) always preempt bulk downloads. Server-side backpressure
>    caps Bluetooth bufferbloat.
> 3. **Racing local DNS cache:** in-memory LRU cache (0ms hits) + parallel
>    `1.1.1.1` / `8.8.8.8` racing on misses.
> 4. **Selective zlib compression:** compresses payloads >256B when it saves
>    >15%, skips already-encrypted media with zero overhead.
> 5. **Aggressive TCP keepalives (60s):** keeps middlebox NAT mappings alive
>    through long-idle chat connections and turns silent death into a prompt
>    reconnect instead of a stuck "sending...".
> 6. **UDP + QUIC relay** (MTU 1420) for calls, HTTP/3 and NTP.
>
> ## How it works
>
> ```text
> phone apps → TUN → VpnService → RFCOMM frames →┐
>                                               bluetooth
> Linux daemon → real TCP/UDP sockets → Wi-Fi ──┘
> ```
>
> The daemon registers a custom BlueZ RFCOMM profile
> (`PAN2_UUID`, channel 22). The phone connects, the daemon relays each stream,
> and the phone's kernel sees a normal VPN interface (`10.200.0.2`, MTU 1420).
>
> ## Requirements
>
> - **Computer:** Linux with BlueZ + a Bluetooth adapter, Wi-Fi/ethernet uplink,
>   `systemd`. Tested on Ubuntu; Raspberry Pi OS works (any Pi with Bluetooth).
> - **Phone:** Android 11+ (minSdk 30), paired with the computer over Bluetooth.
>
> ## Install the server
>
> ```bash
> git clone <your-repo-url> pan2
> cd pan2
> sudo ./server/install.sh        # PREFIX=/usr/local/pan2 to change the target dir
> ```
>
> This installs `python3-dbus`/`bluez`, copies the daemon to `/opt/pan2`,
> enables `pan2-server.service`, and pins your Bluetooth adapter against USB
> autosuspend (which otherwise drops the whole link — see Troubleshooting).
>
> Manual equivalent: copy `server/` somewhere, point `ExecStart` in
> `server/pan2-server.service` at it, and
> `systemctl enable --now pan2-server.service`. Logs: `journalctl -u
> pan2-server.service -f`.
>
> ## Install the app
>
> - **Easy:** download `app-debug.apk` from the Releases page (built
>   automatically for every `v*` tag).
> - **Or build it:** open `android/` in Android Studio, or
>   `cd android && ./gradlew :app:assembleDebug` (needs JDK 21 + Android SDK,
>   compileSdk 37). The APK lands at
>   `android/app/build/outputs/apk/debug/app-debug.apk`.
>
> Install via USB (`adb install app-debug.apk`) or send it to the phone over
> Bluetooth.
>
> ## Connect
>
> 1. Pair the phone with the computer in Bluetooth settings (if not already).
> 2. On the phone, turn **OFF** the Bluetooth "Internet access" (PAN) toggle
>    for the computer — the old BNEP path fights this tunnel for the same link.
> 3. Open **tether**, pick the computer, tap **CONNECT**, accept the VPN prompt.
>
> ## Notes
>
> - No configuration needed. The app lists your bonded devices; the daemon
>   listens on RFCOMM channel 22 under its own UUID, so it coexists with A2DP,
>   HFP and file transfer.
> - The daemon auto-reconnects; brief `Link error … Retrying` lines during a
>   link drop are normal and recover on their own.
> - UI is built with the drop-in Linen Compose design system; see
>   `design/AGENTS.md` before touching screens.
>
> ## Troubleshooting
>
> | Symptom | Fix |
> |---|---|
> | `Link error: read failed …` in a loop, never connects | Phone can't reach the daemon: `systemctl status pan2-server.service`, check the phone is paired, restart Bluetooth on both ends. The app retries secure → insecure → direct channel automatically. |
> | Link drops every few minutes, both sides at once | USB autosuspend on the BT radio. Re-run `install.sh` (it writes the udev rule) or `echo on \| sudo tee /sys/bus/usb/devices/*/power/control` for the BT device. Also keep the phone nearby; check `hcitool lq <mac>`. |
> | Messages stall on send but everything else works | Stale NAT mapping on an idle connection. The daemon's 60s keepalives handle this; if it persists, the app reconnects on retry. Check `journalctl` for session resets. |
> | Old kernel PAN keeps grabbing the link (`bnep0` flapping in `dmesg`) | Phone-side "Internet access" toggle is still on — turn it off. If you run an old PAN autoconnect service, disable it. |
> | Phone can't see the service UUID | `bluetoothctl show` should list the PAN 2.0 vendor UUID. If missing, `systemctl restart pan2-server.service`. |
>
> ## Layout
>
> - `server/pan2_server.py` — BlueZ RFCOMM daemon (systemd: `pan2-server.service`)
> - `server/install.sh` — installer, `server/speedtest.py` — local throughput toy
> - `android/` — native Kotlin `VpnService` app (`:app`, UI in `app.pan2`)
> - `design/` — Linen Compose design system (`com.walsoup.linen`)
> - `.github/workflows/build-apk.yml` — CI builds the APK on every `v*` tag
>
> ## Uninstall
>
> ```bash
> sudo systemctl disable --now pan2-server.service
> sudo rm /etc/systemd/system/pan2-server.service /etc/udev/rules.d/81-pan2-bt-no-autosuspend.rules
> sudo rm -rf /opt/pan2
> ```
>
> ## License
>
> MIT — see LICENSE.

## 4. Please check (Neon)

1. **README accuracy:** every command/claim vs the actual files. Wrong paths?
   Wrong package names? Does `install.sh` really do what the README says?
2. **Pi readiness:** anything Ubuntu-only? (`apt` fallback order is
   apt→dnf→pacman; Pi OS uses apt ✓. Anything x86-only? No — pure Python +
   standard Android build.)
3. **CI file:** will `build-apk.yml` actually work? (AGP 9.4.1 + JDK 21 +
   `platforms;android-37` — is that platform string right? Is
   `softprops/action-gh-release@v2` + `upload-artifact@v4` current?)
4. **Leakage:** any machine-specific value, secret, or personal path left in a
   tracked file? (Known intentional: none. `local.properties`, APK, logs are
   ignored + untracked — confirm via `git status`.)
5. **Legal/hygiene:** MIT + no author name needed elsewhere? `gradle-wrapper.jar`
   committed — fine? Anything in `design/` that shouldn't be public?
6. **Structure:** does the layout make sense to a stranger, or should
   `install.sh` live at repo root? Should `speedtest.py` be documented better?
