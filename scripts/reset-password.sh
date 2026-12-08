#!/bin/bash
# 忘记管理员口令时用：sudo scripts/reset-password.sh
set -euo pipefail
APPDEST="${TRIM_APPDEST:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
PKGVAR="${TRIM_PKGVAR:-/var/apps/fnosvpn/var}"
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行：sudo $0" >&2; exit 1; }
"${APPDEST}/fnosvpn" admin reset-password --config "${PKGVAR}/etc/config.toml"
