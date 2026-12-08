#!/bin/bash
# root 侧安装：放置二进制/配置/unit，并授予 fpk 壳"极窄"的启停权限。
#
# 为什么需要它：fnOS 的 fpk 应用以 package 身份运行、拿不到 root（run-as: root 仅对官方
# 合作企业开放），而 VPN 数据面必须有 CAP_NET_ADMIN。因此控制面以 root 常驻服务运行，
# fpk 只负责桌面入口与启停，启停经 /etc/sudoers.d/fnosvpn 的四条 systemctl 白名单命令。
set -euo pipefail

PREFIX=${PREFIX:-/usr/local/fnosvpn}
ETC=${ETC:-/etc/fnosvpn}
VAR=${VAR:-/var/lib/fnosvpn}
LOG=${LOG:-/var/log/fnosvpn}
UNIT=/etc/systemd/system/fnosvpn.service
SUDOERS=/etc/sudoers.d/fnosvpn
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC_ROOT=${SRC_ROOT:-$(cd "${HERE}/.." && pwd)}
BIN_SRC=${BIN_SRC:-}
LISTEN=${LISTEN:-127.0.0.1:8099}

DRY_RUN=${DRY_RUN:-0}
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1
say() { printf '\033[32m[fnosvpn]\033[0m %s\n' "$*"; }
# run：真正执行命令；DRY_RUN=1 时只打印（供本地演练，不做任何变更）
run() {
  if [ "${DRY_RUN}" = "1" ]; then printf '  [dry-run] %s\n' "$*"; return 0; fi
  "$@"
}
warn() { printf '\033[33m[fnosvpn]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[fnosvpn]\033[0m %s\n' "$*" >&2; exit 1; }

[ "${DRY_RUN}" = "1" ] || [ "$(id -u)" -eq 0 ] || die "请用 root 运行：sudo $0"
command -v systemctl >/dev/null || die "缺少 systemd"
[ -x /usr/sbin/ip ] || warn "未找到 /usr/sbin/ip（apt install iproute2）"
[ -x /usr/sbin/nft ] || warn "未找到 /usr/sbin/nft（apt install nftables）"

# 1) 二进制
run mkdir -p "${PREFIX}"
if [ -n "${BIN_SRC}" ]; then
  run install -m 0755 "${BIN_SRC}" "${PREFIX}/fnosvpn"
elif [ -x "${SRC_ROOT}/bin/fnosvpn" ]; then
  run install -m 0755 "${SRC_ROOT}/bin/fnosvpn" "${PREFIX}/fnosvpn"
elif [ -x "${SRC_ROOT}/fnosvpn" ]; then
  run install -m 0755 "${SRC_ROOT}/fnosvpn" "${PREFIX}/fnosvpn"
else
  die "找不到 fnosvpn 二进制：请先 make build，或用 BIN_SRC=/path/to/fnosvpn 指定"
fi
say "二进制 → ${PREFIX}/fnosvpn"

# 2) 配置与数据目录
run mkdir -p "${ETC}" "${VAR}" "${LOG}"
run chmod 0700 "${ETC}" "${VAR}"
if [ ! -f "${ETC}/config.toml" ] && [ "${DRY_RUN}" = "1" ]; then
  say "[dry-run] 将写入默认配置 → ${ETC}/config.toml（监听 ${LISTEN}）"
elif [ ! -f "${ETC}/config.toml" ]; then
  cat >"${ETC}/config.toml" <<CFG
# FnVPN 主配置。修改后：systemctl restart fnosvpn
listen = "${LISTEN}"
data_dir = "${VAR}"
exec_mode = "live"
log_level = "info"
master_key_path = "${ETC}/master.key"
# 首次启动会生成管理员口令并**只**打印一次（journalctl -u fnosvpn | grep 初始口令）。
# 如需固定口令，取消下一行注释（仅限测试环境）：
# dev_admin_password = "change-me-please"
CFG
  chmod 0600 "${ETC}/config.toml"
  say "写入默认配置 → ${ETC}/config.toml（监听 ${LISTEN}）"
else
  say "保留已有配置 ${ETC}/config.toml"
fi

# 3) systemd unit（源码树：packaging/systemd/；fpk 包内：systemd/）
UNIT_SRC=""
for cand in "${SRC_ROOT}/packaging/systemd/fnosvpn.service" "${SRC_ROOT}/systemd/fnosvpn.service" "${HERE}/../systemd/fnosvpn.service"; do
  if [ -f "${cand}" ]; then UNIT_SRC="${cand}"; break; fi
done
[ -n "${UNIT_SRC}" ] || die "找不到 fnosvpn.service（已查找：${SRC_ROOT}/packaging/systemd、${SRC_ROOT}/systemd）"
run install -m 0644 "${UNIT_SRC}" "${UNIT}"
run systemctl daemon-reload
say "安装 unit（来源 ${UNIT_SRC}）→ ${UNIT}"

# 4) 极窄 sudoers：仅允许 fpk 壳启停本服务（无通配、无 setuid）
if ! getent group fnosvpn >/dev/null; then
  run groupadd --system fnosvpn
  say "创建系统组 fnosvpn"
fi
if [ "${DRY_RUN}" = "1" ]; then
  say "[dry-run] 将写入 sudoers → ${SUDOERS}（四条 systemctl 白名单）"
else
cat >"${SUDOERS}" <<SUDO
# 由 FnVPN 安装脚本生成；仅允许 fpk 壳启停本服务，不允许任何其它命令。
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl start fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl stop fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl restart fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl is-active fnosvpn
SUDO
fi
run chmod 0440 "${SUDOERS}"
if command -v visudo >/dev/null; then
  run visudo -cf "${SUDOERS}" >/dev/null || die "sudoers 语法校验失败：${SUDOERS}"
fi
say "写入 sudoers → ${SUDOERS}"

# 5) 启动
run systemctl enable fnosvpn >/dev/null 2>&1 || true
run systemctl restart fnosvpn
[ "${DRY_RUN}" = "1" ] || sleep 1
if [ "${DRY_RUN}" = "1" ]; then
  say "dry-run 结束：以上为将要执行的动作，未做任何变更"
  exit 0
fi

if systemctl is-active --quiet fnosvpn; then
  say "服务已启动"
  say "首次管理员口令（只打印一次，请注意保存）："
  journalctl -u fnosvpn --no-pager -o cat 2>/dev/null | grep -E '初始口令|initial admin password' | tail -n 2 || \
    warn "未在日志中找到口令；如已设置 dev_admin_password 请直接用它登录"
  say "访问：http://<NAS地址>:8099 （若监听 127.0.0.1，请改 config.toml 的 listen 为 0.0.0.0:8099）"
else
  warn "服务未能启动，查看：journalctl -u fnosvpn -n 80 --no-pager"
  exit 1
fi

say "环境体检：${PREFIX}/fnosvpn doctor --config ${ETC}/config.toml"
