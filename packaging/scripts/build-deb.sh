#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${VERSION:-0.1.1}"
DEB_ARCH="${DEB_ARCH:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
DIST_DIR="${ROOT_DIR}/dist"
PKG_DIR="${DIST_DIR}/deb-root"

echo "[deb] Building release artifacts..."
cd "${ROOT_DIR}"
cargo xtask build --release

rm -rf "${PKG_DIR}"
mkdir -p \
  "${PKG_DIR}/DEBIAN" \
  "${PKG_DIR}/usr/bin" \
  "${PKG_DIR}/usr/lib/proxifier" \
  "${PKG_DIR}/usr/share/proxifier" \
  "${PKG_DIR}/etc/proxifier" \
  "${PKG_DIR}/lib/systemd/system" \
  "${PKG_DIR}/usr/lib/sysusers.d" \
  "${PKG_DIR}/usr/lib/tmpfiles.d" \
  "${PKG_DIR}/usr/share/polkit-1/actions" \
  "${PKG_DIR}/usr/share/applications" \
  "${PKG_DIR}/usr/share/icons/hicolor/scalable/apps"

install -m 0755 target/release/proxifierd "${PKG_DIR}/usr/bin/proxifierd"
install -m 0755 target/release/proxifier-cli "${PKG_DIR}/usr/bin/proxifier-cli"
install -m 0755 target/release/proxifier-run "${PKG_DIR}/usr/bin/proxifier-run"
install -m 0755 target/release/proxifier-ui "${PKG_DIR}/usr/bin/proxifier-ui"
install -m 0644 target/bpfel-unknown-none/release/proxifier-ebpf "${PKG_DIR}/usr/lib/proxifier/proxifier-ebpf"
install -m 0660 config.example.toml "${PKG_DIR}/etc/proxifier/config.toml"
install -m 0644 config.example.toml "${PKG_DIR}/usr/share/proxifier/config.example.toml"
install -m 0644 packaging/systemd/proxifierd.service "${PKG_DIR}/lib/systemd/system/proxifierd.service"
install -m 0644 packaging/systemd/proxifier-sysusers.conf "${PKG_DIR}/usr/lib/sysusers.d/proxifier.conf"
install -m 0644 packaging/systemd/proxifier-tmpfiles.conf "${PKG_DIR}/usr/lib/tmpfiles.d/proxifier.conf"
install -m 0644 packaging/polkit/org.proxifier.linux.policy "${PKG_DIR}/usr/share/polkit-1/actions/org.proxifier.linux.policy"
install -m 0644 packaging/desktop/proxifier-ui.desktop "${PKG_DIR}/usr/share/applications/proxifier-ui.desktop"
install -m 0644 packaging/desktop/proxifier-linux.svg "${PKG_DIR}/usr/share/icons/hicolor/scalable/apps/proxifier-linux.svg"

cat > "${PKG_DIR}/DEBIAN/control" <<EOF
Package: proxifier-linux
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: msojocs <msojocs@github.com>
Depends: libc6, libvulkan1, libxkbcommon0, libfontconfig1
Description: Native Linux eBPF transparent proxy client and traffic controller
 Proxifier for Linux provides fine-grained per-application, domain, IP, UID,
 and container/cgroup transparent proxying powered by pure-Rust Linux eBPF
 (Aya) and a native GPUI desktop client.
EOF

cat > "${PKG_DIR}/DEBIAN/conffiles" <<EOF
/etc/proxifier/config.toml
EOF

cat > "${PKG_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
systemd-sysusers /usr/lib/sysusers.d/proxifier.conf || true
systemd-tmpfiles --create /usr/lib/tmpfiles.d/proxifier.conf || true
mkdir -p /etc/proxifier
chown root:proxifier /etc/proxifier || true
chmod 0775 /etc/proxifier || true
if [ ! -f /etc/proxifier/config.toml ] && [ -f /usr/share/proxifier/config.example.toml ]; then
  install -m 0660 -o root -g proxifier /usr/share/proxifier/config.example.toml /etc/proxifier/config.toml || true
fi
if [ -f /etc/proxifier/config.toml ]; then
  chown root:proxifier /etc/proxifier/config.toml || true
  chmod 0660 /etc/proxifier/config.toml || true
fi
chmod 0755 /run/proxifier || true
if [ -S /run/proxifier/daemon.sock ]; then
  chmod 0666 /run/proxifier/daemon.sock || true
fi
systemctl daemon-reload || true
systemctl enable proxifierd || true
systemctl restart proxifierd || true
echo "Proxifier for Linux installed. Add your desktop user to the 'proxifier' group:"
echo "  sudo usermod -aG proxifier \$USER"
echo "The installer attempted to start the daemon. Log in again after joining the group to enable write access."
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postinst"

cat > "${PKG_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
  remove|deconfigure)
    systemctl stop proxifierd || true
    systemctl disable proxifierd || true
    ;;
  upgrade)
    systemctl stop proxifierd || true
    ;;
esac
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/prerm"

OUT_DEB="${DIST_DIR}/proxifier-linux_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "${PKG_DIR}" "${OUT_DEB}"
echo "[deb] Created ${OUT_DEB}"
