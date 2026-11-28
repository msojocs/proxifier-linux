#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="${VERSION:-0.1.0}"
RPM_TOP="${ROOT_DIR}/dist/rpmbuild"

mkdir -p "${RPM_TOP}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
git -C "${ROOT_DIR}" archive --format=tar.gz --prefix="proxifier-linux-${VERSION}/" HEAD \
  -o "${RPM_TOP}/SOURCES/proxifier-linux-${VERSION}.tar.gz"
cp "${ROOT_DIR}/packaging/rpm/proxifier-linux.spec" "${RPM_TOP}/SPECS/proxifier-linux.spec"

rpmbuild --define "_topdir ${RPM_TOP}" -bb "${RPM_TOP}/SPECS/proxifier-linux.spec"
echo "[rpm] Packages written under ${RPM_TOP}/RPMS"
