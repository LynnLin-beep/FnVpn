#!/bin/bash
# 构建 .fpk 安装包（含前端与 Go 二进制）。
#
# 两种模式：
#   1) 有 fnpack  → 用官方工具打包（推荐，产物可直接上架）
#   2) 无 fnpack  → 按官方文档的 fpk 布局产出 tar.gz（compat 模式，**未经 fnpack 校验**，
#                  仅供本地验证与 GitHub Release 附件；上架前请用 fnpack 重打）
#
# 用法：
#   scripts/build-fpk.sh                    # 当前架构
#   scripts/build-fpk.sh --arch all         # x86_64 + aarch64
#   scripts/build-fpk.sh --version 0.1.0 --no-web
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "${ROOT}"

VERSION=$(git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || echo 0.1.0)
ARCHS="$(uname -m)"
WITH_WEB=1

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCHS="$2"; shift 2 ;;
    --arch=*) ARCHS="${1#*=}"; shift ;;
    --version) VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --no-web) WITH_WEB=0; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

say() { printf '\033[32m[fpk]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[fpk]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[fpk]\033[0m %s\n' "$*" >&2; exit 1; }

command -v go >/dev/null || die "缺少 go（建议先 . scripts/dev-env.sh）"

# 1) 前端
if [ "${WITH_WEB}" -eq 1 ]; then
  if [ -d web/node_modules ]; then
    say "构建前端…"
    (cd web && npm run build >/dev/null)
    rm -rf internal/web/dist && mkdir -p internal/web/dist
    cp -r web/dist/. internal/web/dist/
  else
    warn "web/node_modules 不存在，跳过前端构建（使用已入库的 internal/web/dist）"
  fi
fi

# 2) 图标（确保与生成器一致）
python3 scripts/gen-assets.py >/dev/null

map_arch() {
  case "$1" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    all) echo "all" ;;
    *) die "不支持的架构：$1" ;;
  esac
}

pack_one() {
  local goarch="$1"
  local outdir="${ROOT}/build/fpk/${goarch}"
  local appdir="${outdir}/app/server"
  rm -rf "${outdir}"
  mkdir -p "${appdir}"

  say "编译 linux/${goarch}…"
  # -buildvcs=false 与 -buildid= 保证同源同版本可复现（CI 会用 fnpack.json 的 sha256 校验）
  CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" \
    go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
    -o "${appdir}/fnosvpn" ./cmd/fnosvpn

  # fpk 载荷：二进制 + root 侧安装材料（用户装完后按 README 跑一次）
  cp -r packaging/systemd "${appdir}/systemd"
  mkdir -p "${appdir}/scripts"
  cp scripts/install.sh scripts/uninstall.sh scripts/reset-password.sh "${appdir}/scripts/"
  cp LICENSE "${appdir}/LICENSE"
  [ -d docs ] && mkdir -p "${appdir}/docs" && cp -r docs/superpowers/specs "${appdir}/docs/" || true

  # 桌面入口必须落在 app/ 里（安装后 = ${TRIM_APPDEST}/ui/config）。
  # 官方文档：「app/ 目录对应安装后的 target，桌面 UI 配置必须放在 app/ui/ 下」。
  # 放包根（Docker 应用的那种布局）会导致入口根本不注册 —— 应用卡片上没有「打开」。
  mkdir -p "${appdir}/ui/images"
  cp packaging/fpk/ui/config "${appdir}/ui/config"
  # 文档约定的尺寸占位是 icon_{0}.png → 文件名叫 icon_64.png / icon_256.png
  cp fnosvpn/ICON.PNG "${appdir}/ui/images/icon_64.png"
  cp fnosvpn/ICON_256.PNG "${appdir}/ui/images/icon_256.png"

  # fpk 元数据
  mkdir -p "${outdir}/cmd" "${outdir}/config" "${outdir}/wizard"
  cp packaging/fpk/cmd/* "${outdir}/cmd/"
  cp packaging/fpk/config/* "${outdir}/config/"
  cp packaging/fpk/wizard/* "${outdir}/wizard/"
  cp fnosvpn/ICON.PNG fnosvpn/ICON_256.PNG "${outdir}/"
  chmod +x "${outdir}/cmd/"*

  # manifest：填版本与 platform
  python3 - "$outdir" "$VERSION" "$goarch" <<'PY'
import re, sys, pathlib
outdir, version, goarch = sys.argv[1], sys.argv[2], sys.argv[3]
src = pathlib.Path("packaging/fpk/manifest").read_text()
src = re.sub(r"(?m)^version\s*=.*$", f"version         = {version}", src)
platform = "x86" if goarch == "amd64" else ("arm" if goarch == "arm64" else "all")
src = re.sub(r"(?m)^platform\s*=.*$", f"platform        = {platform}", src)
pathlib.Path(outdir, "manifest").write_text(src)
PY

  # app.tgz + md5（官方要求 manifest 里写 app.tgz 的 md5）
  # 确定性打包：固定 mtime/owner/排序，gzip -n 去掉时间戳 → 同输入同字节
  TARFLAGS=(--sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --format=gnu)
  ( cd "${appdir}" && tar "${TARFLAGS[@]}" -cf - . | gzip -n -9 > "${outdir}/app.tgz" ) || die "打包 app.tgz 失败"
  # 打包自检（必须放在 app.tgz 生成之后）：桌面入口在 app/ 内（target/ui），
  # 包根不能有 ui —— 放错层级时飞牛不注册入口，表现为应用卡片没有「打开」（0.1.5 踩过）。
  tar tzf "${outdir}/app.tgz" | grep -qx './ui/config' \
    || die "app.tgz 缺少 ./ui/config：桌面入口必须在 app/ui/ 下（否则不注册，卡片无「打开」）"
  [ ! -e "${outdir}/ui" ] || die "包根不应存在 ui/（那是 Docker 应用布局）"
  # 入口 ID 必须与 manifest 的 desktop_applaunchname 完全一致，
  # 否则飞牛解析不到默认入口 → 卡片没有「打开」、图标回退占位（0.1.5/0.1.6 踩过）。
  local launch entry_keys
  launch=$(sed -nE 's/^[[:space:]]*desktop_applaunchname[[:space:]]*=[[:space:]]*//p' "${outdir}/manifest" | head -n1)
  entry_keys=$(python3 -c 'import json,sys;print(" ".join(json.load(open(sys.argv[1]))[".url"].keys()))' "${appdir}/ui/config")
  case " ${entry_keys} " in
    *" ${launch} "*) say "入口自检通过：${launch} ∈ {${entry_keys}}" ;;
    *) die "desktop_applaunchname=${launch} 未出现在 ui/config 的入口里（现有：${entry_keys}）" ;;
  esac

  local md5
  md5=$(md5sum "${outdir}/app.tgz" | awk '{print $1}') || die "计算 app.tgz md5 失败"
  printf 'md5             = %s\n' "${md5}" >>"${outdir}/manifest"

  local name="fnosvpn_v${VERSION}_${goarch}"
  mkdir -p fnosvpn/fpk
  if command -v fnpack >/dev/null; then
    ( cd "${outdir}" && fnpack build >/dev/null )
    local built
    built=$(find "${outdir}" -maxdepth 1 -name '*.fpk' | head -n1)
    [ -n "${built}" ] || die "fnpack 未产出 .fpk"
    cp "${built}" "fnosvpn/fpk/${name}.fpk"
  else
    ( cd "${outdir}" && tar "${TARFLAGS[@]}" -cf - \
        manifest app.tgz cmd config wizard ICON.PNG ICON_256.PNG | gzip -n -9 ) > "fnosvpn/fpk/${name}.fpk"
    warn "compat 模式：未使用 fnpack，产物布局按官方文档手工组装，上架前请用 fnpack 重打"
  fi

  local fpk="fnosvpn/fpk/${name}.fpk"
  local sha size
  sha=$(sha256sum "${fpk}" | awk '{print $1}')
  size=$(stat -c %s "${fpk}")
  say "产出 ${fpk}"
  printf '  arch=%s\n  sha256=%s\n  size=%s\n' "${goarch}" "${sha}" "${size}"
  printf '{"arch":"%s","file":"%s","sha256":"%s","size":%s}\n' "${goarch}" "${fpk}" "${sha}" "${size}" \
    >>build/fpk-index.jsonl
}

for a in ${ARCHS//,/ }; do
  case "$(map_arch "$a")" in
    all) pack_one amd64; pack_one arm64 ;;
    *) pack_one "$(map_arch "$a")" ;;
  esac
done

say "完成。索引：build/fpk-index.jsonl"
warn "changelog / os_min_version / 发布信息见 fnpack.json；版本号请与 manifest 保持一致。"
