#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${VERSION:-0.1.0}"
ARCH="${ARCH:-$(uname -m)}"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="${DIST_DIR}/proxifier-linux-${VERSION}-${ARCH}"

echo "[tarball] Building eBPF bytecode and release binaries..."
cd "${ROOT_DIR}"
cargo xtask build --release

rm -rf "${STAGE_DIR}"
mkdir -p \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/usr/lib/proxifier" \
  "${STAGE_DIR}/etc/proxifier" \
  "${STAGE_DIR}/usr/lib/systemd/system" \
  "${STAGE_DIR}/usr/lib/sysusers.d" \
  "${STAGE_DIR}/usr/lib/tmpfiles.d" \
  "${STAGE_DIR}/usr/share/polkit-1/actions" \
  "${STAGE_DIR}/usr/share/applications" \
  "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps"

install -m 0755 target/release/proxifierd "${STAGE_DIR}/usr/bin/proxifierd"
install -m 0755 target/release/proxifier-cli "${STAGE_DIR}/usr/bin/proxifier-cli"
install -m 0755 target/release/proxifier-run "${STAGE_DIR}/usr/bin/proxifier-run"
install -m 0755 target/release/proxifier-ui "${STAGE_DIR}/usr/bin/proxifier-ui"
install -m 0644 target/bpfel-unknown-none/release/proxifier-ebpf "${STAGE_DIR}/usr/lib/proxifier/proxifier-ebpf"
install -m 0640 config.example.toml "${STAGE_DIR}/etc/proxifier/config.toml"
install -m 0644 packaging/systemd/proxifierd.service "${STAGE_DIR}/usr/lib/systemd/system/proxifierd.service"
install -m 0644 packaging/systemd/proxifier-sysusers.conf "${STAGE_DIR}/usr/lib/sysusers.d/proxifier.conf"
install -m 0644 packaging/systemd/proxifier-tmpfiles.conf "${STAGE_DIR}/usr/lib/tmpfiles.d/proxifier.conf"
install -m 0644 packaging/polkit/org.proxifier.linux.policy "${STAGE_DIR}/usr/share/polkit-1/actions/org.proxifier.linux.policy"
install -m 0644 packaging/desktop/proxifier-ui.desktop "${STAGE_DIR}/usr/share/applications/proxifier-ui.desktop"
install -m 0644 packaging/desktop/proxifier-linux.svg "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/proxifier-linux.svg"

OUT_TAR="${DIST_DIR}/proxifier-linux-${VERSION}-${ARCH}.tar.gz"
tar -C "${DIST_DIR}" -czf "${OUT_TAR}" "proxifier-linux-${VERSION}-${ARCH}"
echo "[tarball] Created ${OUT_TAR}"
