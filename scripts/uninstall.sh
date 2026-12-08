#!/bin/bash
# 卸载：停服务、删 unit 与 sudoers；数据默认保留（--purge 才删）。
set -euo pipefail
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行：sudo $0 [--purge]" >&2; exit 1; }

systemctl disable --now fnosvpn 2>/dev/null || true
rm -f /etc/systemd/system/fnosvpn.service /etc/sudoers.d/fnosvpn
systemctl daemon-reload || true
rm -f /usr/local/fnosvpn/fnosvpn
rmdir /usr/local/fnosvpn 2>/dev/null || true

if [ "${PURGE}" -eq 1 ]; then
  rm -rf /etc/fnosvpn /var/lib/fnosvpn /var/log/fnosvpn
  echo "已删除配置与数据"
else
  echo "已保留 /etc/fnosvpn 与 /var/lib/fnosvpn（--purge 可删除）"
fi
