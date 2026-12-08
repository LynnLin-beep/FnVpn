#!/bin/bash
# 开发环境：把 Go 的缓存放到仓库内 .cache/（某些环境 $HOME 不可写），并给出可用的代理。
# 用法：. scripts/dev-env.sh
#
# 若本机还没有 Go，可自行安装 1.22+：
#   curl -fsSL https://go.dev/dl/go1.23.4.linux-amd64.tar.gz | tar -xz -C "$HOME/.local/toolchain"
#   export PATH="$HOME/.local/toolchain/go/bin:$PATH"

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)

# 已存在的本地工具链优先（便于离线/受限环境）
for candidate in "${HOME}/.local/toolchain/go/bin" "/tmp/fnosvpn-toolchain/go/bin"; do
  if [ -x "${candidate}/go" ]; then
    case ":${PATH}:" in *":${candidate}:"*) ;; *) export PATH="${candidate}:${PATH}" ;; esac
  fi
done

export GOPATH="${GOPATH:-/tmp/fnosvpn-gopath}"
export GOCACHE="${ROOT}/.cache/go-build"
export GOTMPDIR="${ROOT}/.cache/go-tmp"
export CGO_ENABLED="${CGO_ENABLED:-0}"
# 部分地区 proxy.golang.org 不可达；保留校验
export GOPROXY="${GOPROXY:-https://goproxy.cn,https://goproxy.io,direct}"
export GOSUMDB="${GOSUMDB:-sum.golang.google.cn}"
export npm_config_cache="${ROOT}/.cache/npm"

mkdir -p "${GOCACHE}" "${GOTMPDIR}"

if ! command -v go >/dev/null; then
  echo "[dev-env] 未找到 go，请先安装 Go 1.22+ 后重试" >&2
  return 1 2>/dev/null || exit 1
fi
echo "[dev-env] go=$(go version | awk '{print $3}') gopath=${GOPATH}"
