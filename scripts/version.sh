#!/bin/bash
# 版本号唯一来源：fnpack.json 的 releases 段（取唯一/最新的那个键）。
# 打包、CI、Release 都从这里取，避免出现 "master" 这种分支名当版本号。
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
python3 - "$ROOT/fnpack.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rels = d["apps"]["fnosvpn"]["releases"]
if len(rels) != 1:
    print(f"fnpack.json 里应当只有一个版本，实际 {list(rels)}", file=sys.stderr)
    sys.exit(1)
print(next(iter(rels)))
PY
