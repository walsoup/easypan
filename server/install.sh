#!/usr/bin/env bash
#
# EasyPan server installer (Linux + BlueZ).
# Copies the daemon to $PREFIX (default /opt/easypan), installs the systemd unit
# and a USB-autosuspend exception for the local Bluetooth adapter, then
# enables and starts the service.
#
#   sudo ./server/install.sh            # install to /opt/easypan
#   sudo PREFIX=/usr/local/easypan ./server/install.sh
#
set -euo pipefail

PREFIX="${PREFIX:-/opt/easypan}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "Re-running with sudo..."
    exec sudo PREFIX="$PREFIX" "$0" "$@"
fi

echo "==> Installing system packages"
if command -v apt-get >/dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-dbus python3-gi bluez
elif command -v dnf >/dev/null; then
    dnf install -y -q python3 dbus-python python3-gobject bluez
elif command -v pacman >/dev/null; then
    pacman -Sy --noconfirm --needed python python-dbus python-gobject bluez bluez-utils
else
    echo "No supported package manager (apt/dnf/pacman). Install manually:"
    echo "  python3, python3-dbus (dbus-python), python3-gi, bluez"
fi

echo "==> Copying daemon to $PREFIX"
mkdir -p "$PREFIX"
cp -r "$REPO_DIR/server" "$PREFIX/"
chmod 644 "$PREFIX/server/easypan_server.py"

echo "==> Installing systemd unit"
cat > /etc/systemd/system/easypan-server.service <<EOF
[Unit]
Description=EasyPan Bluetooth Reverse-Tethering Server
After=bluetooth.service network-online.target NetworkManager.service
Wants=bluetooth.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 $PREFIX/server/easypan_server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now easypan-server.service

echo "==> Disabling USB autosuspend for Bluetooth adapters"
# USB autosuspend puts the BT radio to sleep between packets and drops the
# whole link. Detect the local adapter(s) and pin them on. Onboard Pi
# Bluetooth rides UART/SDIO instead of USB, so finding nothing is fine.
RULE=/etc/udev/rules.d/81-easypan-bt-no-autosuspend.rules
TMP_RULE="$(mktemp)"
FOUND=0
for hci in /sys/class/bluetooth/hci*; do
    [ -e "$hci" ] || continue
    node="$(readlink -f "$hci/device")"
    while [ "$node" != "/" ] && [ ! -e "$node/idVendor" ]; do
        node="$(dirname "$node")"
    done
    if [ -e "$node/idVendor" ]; then
        vid="$(cat "$node/idVendor")"
        pid="$(cat "$node/idProduct")"
        echo "ACTION==\"add\", SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"$vid\", ATTRS{idProduct}==\"$pid\", ATTR{power/control}=\"on\"" >> "$TMP_RULE"
        echo on > "$node/power/control" 2>/dev/null || true
        echo "    pinned ${hci##*/} ($vid:$pid)"
        FOUND=1
    fi
done
if [ "$FOUND" -eq 1 ]; then
    mv "$TMP_RULE" "$RULE"
    udevadm control --reload
else
    rm -f "$TMP_RULE"
    echo "    no USB Bluetooth adapter found, skipping udev rule"
fi

echo
echo "==> Done. Check status with:"
echo "    systemctl status easypan-server.service"
echo "    journalctl -u easypan-server.service -f"
echo
echo "Next: pair your phone with this computer over Bluetooth, install the"
echo "Android app (Releases page or build it: cd android && ./gradlew :app:assembleDebug),"
echo "turn OFF the phone's Bluetooth \"Internet access\" (PAN) toggle, and tap CONNECT."
