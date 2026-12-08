#!/bin/bash
# root 侧安装：放置二进制/配置/unit/sudoers，并（首次）生成管理员口令。
#
# 为什么需要 root：VPN 数据面要 CAP_NET_ADMIN，而 fnOS 第三方 fpk 只能以 package 运行。
# 因此控制面做成 root 常驻服务，fpk 只负责入口与启停（经极窄 sudoers）。
#
# 两种用法：
#   交互（人肉）：sudo scripts/install.sh
#   非交互（fpk 安装钩子以 root 调用）：scripts/install.sh --non-interactive
#     —— 口令写进 $TRIM_TEMP_LOGFILE，应用中心安装结束后直接弹出给用户看
#
# 其它参数：--listen <addr>（默认 0.0.0.0:8099）--force-password（即使已有库也重设口令）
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
LISTEN=${LISTEN:-0.0.0.0:8099}
DRY_RUN=${DRY_RUN:-0}
NON_INTERACTIVE=0
FORCE_PASSWORD=0

while [ $# -gt 0 ]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --listen=*) LISTEN="${1#*=}"; shift ;;
    --force-password) FORCE_PASSWORD=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

say() { printf '\033[32m[fnosvpn]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[fnosvpn]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[fnosvpn]\033[0m %s\n' "$*" >&2; exit 1; }
run() { if [ "${DRY_RUN}" = "1" ]; then printf '  [dry-run] %s\n' "$*"; return 0; fi; "$@"; }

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

# 2) 目录与配置（已存在则保留，升级不覆盖用户配置）
FRESH_DB=0
[ -s "${VAR}/state.db" ] || FRESH_DB=1
run mkdir -p "${ETC}" "${VAR}" "${LOG}"
run chmod 0700 "${ETC}" "${VAR}"
if [ ! -f "${ETC}/config.toml" ]; then
  if [ "${DRY_RUN}" = "1" ]; then
    say "[dry-run] 将写入默认配置 → ${ETC}/config.toml（监听 ${LISTEN}）"
  else
    cat >"${ETC}/config.toml" <<CFG
# FnVPN 主配置。修改后：systemctl restart fnosvpn
listen = "${LISTEN}"
data_dir = "${VAR}"
exec_mode = "live"
log_level = "info"
master_key_path = "${ETC}/master.key"
# 管理员口令在安装时生成并只显示一次；忘记可用：
#   sudo fnosvpn admin reset-password --config ${ETC}/config.toml
CFG
    chmod 0600 "${ETC}/config.toml"
    say "写入默认配置 → ${ETC}/config.toml（监听 ${LISTEN}）"
  fi
else
  say "保留已有配置 ${ETC}/config.toml"
fi

# 3) systemd unit（源码树 packaging/systemd/；fpk 包内 systemd/）
UNIT_SRC=""
for cand in "${SRC_ROOT}/packaging/systemd/fnosvpn.service" "${SRC_ROOT}/systemd/fnosvpn.service" "${HERE}/../systemd/fnosvpn.service"; do
  [ -f "${cand}" ] && { UNIT_SRC="${cand}"; break; }
done
[ -n "${UNIT_SRC}" ] || die "找不到 fnosvpn.service（已查找：${SRC_ROOT}/packaging/systemd、${SRC_ROOT}/systemd）"
run install -m 0644 "${UNIT_SRC}" "${UNIT}"
run systemctl daemon-reload
say "安装 unit（来源 ${UNIT_SRC}）→ ${UNIT}"

# 4) 极窄 sudoers：只允许 fpk 壳启停本服务
if ! getent group fnosvpn >/dev/null; then
  run groupadd --system fnosvpn
  say "创建系统组 fnosvpn"
fi
if getent passwd fnosvpn >/dev/null; then
  # fpk 的 privilege 里 username/groupname 都是 fnosvpn；确保主组之外也显式加进去，
  # 否则 %fnosvpn 的 sudoers 规则对进程不生效（表现就是"sudo 要密码"）。
  run usermod -aG fnosvpn fnosvpn 2>/dev/null || true
  say "确保用户 fnosvpn 属于组 fnosvpn"
else
  warn "未找到系统用户 fnosvpn（应用尚未创建用户时会这样；安装完成后重跑本脚本即可）"
fi

if [ "${DRY_RUN}" = "1" ]; then
  say "[dry-run] 将写入 sudoers → ${SUDOERS}（systemctl 白名单，含 /bin 与 /usr/bin 双路径）"
else
  cat >"${SUDOERS}" <<SUDO
# 由 FnVPN 安装脚本生成；仅允许 fpk 壳启停本服务，不允许任何其它命令。
# 同时写 /usr/bin 与 /bin：usrmerge 发行版里 sudo 按传入路径匹配，两种写法都要覆盖。
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl start fnosvpn, /bin/systemctl start fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl stop fnosvpn, /bin/systemctl stop fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl restart fnosvpn, /bin/systemctl restart fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl is-active fnosvpn, /bin/systemctl is-active fnosvpn
SUDO
  chmod 0440 "${SUDOERS}"
  command -v visudo >/dev/null && { visudo -cf "${SUDOERS}" >/dev/null || die "sudoers 语法校验失败：${SUDOERS}"; }
fi
say "写入 sudoers → ${SUDOERS}"

# 5) 首次安装：先设口令再起服务（顺序很关键：服务先起会自己生成一份只进 journal 的口令）
PASSWORD=""
if [ "${FRESH_DB}" = "1" ] || [ "${FORCE_PASSWORD}" = "1" ]; then
  if [ "${DRY_RUN}" = "1" ]; then
    say "[dry-run] 将生成管理员口令（fnosvpn admin reset-password --print）"
  else
    PASSWORD=$("${PREFIX}/fnosvpn" admin reset-password --config "${ETC}/config.toml" 2>/dev/null || true)
    [ -n "${PASSWORD}" ] || die "生成管理员口令失败（fnosvpn admin reset-password）"
  fi
fi

# 6) 启动
run systemctl enable fnosvpn >/dev/null 2>&1 || true
run systemctl restart fnosvpn
if [ "${DRY_RUN}" = "1" ]; then
  say "dry-run 结束：以上为将要执行的动作，未做任何变更"
  exit 0
fi
sleep 1
systemctl is-active --quiet fnosvpn || {
  warn "服务未能启动，查看：journalctl -u fnosvpn -n 80 --no-pager"
  exit 1
}
say "服务已启动"

# 7) 口令回显：应用中心安装时写 TRIM_TEMP_LOGFILE（用户可见弹窗），否则打到终端
if [ -n "${PASSWORD}" ]; then
  HW=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ -n "${HW}" ] || HW='<NAS地址>'
  MSG="FnVPN 已就绪
管理员口令（只显示这一次，请立即保存）：${PASSWORD}
控制台：http://${HW}:8099
忘记口令：sudo fnosvpn admin reset-password --config ${ETC}/config.toml"
  if [ -n "${TRIM_TEMP_LOGFILE:-}" ]; then
    printf '%s\n' "${MSG}" >>"${TRIM_TEMP_LOGFILE}"
  fi
  printf '%s\n' "${MSG}"
else
  say "已存在数据库：保留原管理员口令（如需重设：sudo fnosvpn admin reset-password --config ${ETC}/config.toml）"
  say "访问：http://$(hostname -I 2>/dev/null | awk '{print $1}'):8099"
fi
