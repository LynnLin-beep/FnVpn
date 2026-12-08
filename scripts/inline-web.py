#!/usr/bin/env python3
"""把打包后的 JS/CSS 内联进 index.html，让前端变成**单文件自包含页面**。

为什么：应用会被飞牛统一网关挂在 /app/<appname> 这类子路径下，
`<script src="./assets/x.js">` 的相对解析一旦与服务端剥前缀规则错位，就会
"HTML 拿到了、JS 404、整页白屏"。内联后 index.html 不依赖任何相对路径，
任何挂载前缀下都能直接渲染（API 仍用运行时算出的 API_BASE，见 web/src/api.ts）。

用法（在 web/ 目录下）：python3 ../scripts/inline-web.py dist
"""
from __future__ import annotations

import pathlib
import re
import sys

dist = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
index = dist / "index.html"
html = index.read_text(encoding="utf-8")


def read_local(url: str) -> str:
    rel = url.lstrip("./").split("?")[0]
    return (dist / rel).read_text(encoding="utf-8")


def inline_script(m: re.Match) -> str:
    head, src, tail = m.group(1), m.group(2), m.group(3)
    code = read_local(src).replace("</script>", "<\\/script>")
    keep = ' type="module"' if "module" in (head + tail) else ""
    return f'<script{keep} data-inlined="1">\n{code}\n</script>'


def inline_style(m: re.Match) -> str:
    css = read_local(m.group(1))
    return f'<style data-inlined="1">\n{css}\n</style>'


before = html
html = re.sub(r'<script([^>]*?)\ssrc="([^"]+)"([^>]*)></script>', inline_script, html)
html = re.sub(r'<link[^>]*\srel="stylesheet"[^>]*\shref="([^"]+)"[^>]*>', inline_style, html)
html = re.sub(r'<link[^>]*\shref="([^"]+)"[^>]*\srel="stylesheet"[^>]*>', inline_style, html)

if html == before:
    print("inline-web: 未发现外链资源（可能已内联）", file=sys.stderr)
index.write_text(html, encoding="utf-8")
print(f"inline-web: 已内联 → {index}（{len(html)} bytes），外链 src=./assets 残留 {html.count(chr(39)+'./assets')} 处")
