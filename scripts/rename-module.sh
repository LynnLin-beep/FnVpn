#!/bin/bash
# 把 Go 模块路径改成你自己的仓库地址（推送到 GitHub 前通常需要一次）。
#
# 用法：scripts/rename-module.sh github.com/<you>/<repo>
set -euo pipefail
[ $# -eq 1 ] || { echo "用法：$0 github.com/<you>/<repo>" >&2; exit 2; }
NEW="$1"
OLD=$(awk '/^module /{print $2}' go.mod)
[ -n "${OLD}" ] || { echo "读不到 go.mod 的 module 行" >&2; exit 1; }
[ "${OLD}" = "${NEW}" ] && { echo "模块路径已经是 ${NEW}"; exit 0; }

echo "模块路径：${OLD} → ${NEW}"
grep -rl --include='*.go' --include='go.mod' --include='*.md' --include='*.sh' \
  --include='*.yml' --include='*.json' -F "${OLD}" . | while read -r f; do
  sed -i "s|${OLD}|${NEW}|g" "$f"
  echo "  改写 $f"
done

if command -v go >/dev/null; then
  go build ./... && echo "构建通过"
fi
echo "记得同步 README/CI 里的仓库地址。"
