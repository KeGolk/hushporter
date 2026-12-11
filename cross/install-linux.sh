#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
sudo install -d -o root -g root -m 0755 /usr/local/libexec/hushporter
sudo install -o root -g root -m 0755 "$here/hushporter-gate" /usr/local/libexec/hushporter/hushporter-gate
sudo install -o root -g root -m 0755 "$here/hushporter" /usr/local/bin/hushporter

if command -v systemctl >/dev/null 2>&1; then
  mkdir -p "${HOME}/.config/systemd/user"
  cp "$here/hushporter-gate.service" "${HOME}/.config/systemd/user/hushporter-gate.service"
  echo "Installed systemd user unit at ~/.config/systemd/user/hushporter-gate.service"
  echo "Enable with: systemctl --user enable --now hushporter-gate"
fi
echo "Installed Hushporter 1.0 for Linux."
