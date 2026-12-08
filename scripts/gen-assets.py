#!/usr/bin/env python3
"""生成应用商店资源（图标与示意图），零外部依赖、可复现。

产物：
  fnosvpn/ICON_256.PNG        256x256 应用图标
  fnosvpn/ICON.PNG            64x64   小图标（由 256 缩制）
  fnosvpn/Preview/1..3.png    1200x750 示意图（上线前请替换为真机截图）

设计说明：
  - 纯标准库（zlib + struct）直接写 PNG，不依赖 Pillow，保证在 fnOS 打包机/CI 上都能跑。
  - 图形是"几何示意"而非产品截图：深色底 + 隧道环 + 三路分流，
    避免用假截图冒充真机界面。
  - 输出确定性：同一版本重跑字节一致（无时间戳、无随机）。

用法：
  python3 scripts/gen-assets.py            # 写入 fnosvpn/
  python3 scripts/gen-assets.py --check    # 只校验现有文件是否与生成结果一致
"""

from __future__ import annotations

import argparse
import struct
import sys
import zlib
from pathlib import Path

BG = (11, 15, 20, 255)          # #0b0f14 深色底
PANEL = (19, 25, 34, 255)       # #131922
LINE = (34, 48, 66, 255)        # #223042
TEAL = (53, 194, 161, 255)      # #35c2a1 主色
TEAL_DIM = (29, 77, 67, 255)
TEXT = (230, 237, 243, 255)
MUTED = (139, 152, 169, 255)
WARN = (210, 153, 34, 255)


class Canvas:
    """极简 RGBA 画布，提供矩形/圆角/线段/圆环绘制。"""

    def __init__(self, w: int, h: int | None = None, fill=BG) -> None:
        h = w if h is None else h
        self.w, self.h = w, h
        self.px = bytearray(fill * (w * h))

    def _set(self, x: int, y: int, c) -> None:
        if 0 <= x < self.w and 0 <= y < self.h:
            i = (y * self.w + x) * 4
            self.px[i : i + 4] = bytes(c)

    def rect(self, x0: int, y0: int, x1: int, y1: int, c) -> None:
        for y in range(max(0, y0), min(self.h, y1)):
            row = (y * self.w) * 4
            self.px[row + max(0, x0) * 4 : row + min(self.w, x1) * 4] = bytes(c) * (
                min(self.w, x1) - max(0, x0)
            )

    def round_rect(self, x0: int, y0: int, x1: int, y1: int, r: int, c) -> None:
        r = max(0, min(r, (x1 - x0) // 2, (y1 - y0) // 2))
        self.rect(x0 + r, y0, x1 - r, y1, c)
        self.rect(x0, y0 + r, x0 + r, y1 - r, c)
        self.rect(x1 - r, y0 + r, x1, y1 - r, c)
        for cx, cy in (
            (x0 + r, y0 + r),
            (x1 - r - 1, y0 + r),
            (x0 + r, y1 - r - 1),
            (x1 - r - 1, y1 - r - 1),
        ):
            self.disc(cx, cy, r, c)

    def disc(self, cx: int, cy: int, r: int, c) -> None:
        for y in range(cy - r, cy + r + 1):
            for x in range(cx - r, cx + r + 1):
                if (x - cx) ** 2 + (y - cy) ** 2 <= r * r:
                    self._set(x, y, c)

    def ring(self, cx: int, cy: int, r: int, thick: int, c) -> None:
        inner = max(0, r - thick)
        for y in range(cy - r, cy + r + 1):
            for x in range(cx - r, cx + r + 1):
                d = (x - cx) ** 2 + (y - cy) ** 2
                if inner * inner <= d <= r * r:
                    self._set(x, y, c)

    def line(self, x0: int, y0: int, x1: int, y1: int, thick: int, c) -> None:
        steps = max(abs(x1 - x0), abs(y1 - y0), 1)
        for i in range(steps + 1):
            t = i / steps
            x = round(x0 + (x1 - x0) * t)
            y = round(y0 + (y1 - y0) * t)
            for dy in range(-thick // 2, thick // 2 + 1):
                for dx in range(-thick // 2, thick // 2 + 1):
                    self._set(x + dx, y + dy, c)

    def scale_nearest(self, size: int) -> "Canvas":
        out = Canvas(size, size, (0, 0, 0, 0))
        for y in range(size):
            sy = y * self.h // size
            for x in range(size):
                sx = x * self.w // size
                i = (sy * self.w + sx) * 4
                out._set(x, y, tuple(self.px[i : i + 4]))
        return out

    def png(self) -> bytes:
        raw = bytearray()
        stride = self.w * 4
        for y in range(self.h):
            raw.append(0)  # filter type 0
            raw += self.px[y * stride : (y + 1) * stride]

        def chunk(tag: bytes, data: bytes) -> bytes:
            return (
                struct.pack(">I", len(data))
                + tag
                + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", self.w, self.h, 8, 6, 0, 0, 0)
        return (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
            + chunk(b"IEND", b"")
        )


def icon(size: int = 256) -> Canvas:
    c = Canvas(size)
    s = size / 256.0

    def u(v: float) -> int:
        return int(round(v * s))

    # 外层圆角底板
    c.round_rect(u(8), u(8), u(248), u(248), u(44), PANEL)
    c.round_rect(u(8), u(8), u(248), u(16), u(4), TEAL_DIM)
    # 隧道环（表示多协议入口）
    c.ring(u(128), u(104), u(58), u(9), TEAL)
    # 三条分流线：左（服务端/入站）、右（客户端/出站）、下（策略路由）
    c.line(u(74), u(104), u(26), u(176), u(8), TEAL_DIM)
    c.line(u(182), u(104), u(230), u(176), u(8), TEAL_DIM)
    c.line(u(128), u(162), u(128), u(214), u(8), TEAL)
    # 节点
    c.disc(u(26), u(176), u(13), TEAL)
    c.disc(u(230), u(176), u(13), TEAL)
    c.disc(u(128), u(214), u(13), TEAL)
    # 环内 VPN 记号：两个短竖 + 连接（抽象锁舌）
    c.round_rect(u(112), u(72), u(124), u(136), u(6), TEXT)
    c.round_rect(u(132), u(72), u(144), u(136), u(6), TEXT)
    c.round_rect(u(112), u(98), u(144), u(110), u(6), TEAL)
    return c


def preview(kind: int, w: int = 1200, h: int = 750) -> Canvas:
    c = Canvas(w, h)
    pad = 44
    # 顶部标题条
    c.round_rect(pad, pad, w - pad, pad + 56, 14, PANEL)
    c.disc(pad + 30, pad + 28, 10, TEAL)
    c.round_rect(pad + 56, pad + 18, pad + 336, pad + 38, 8, MUTED)
    c.round_rect(w - pad - 168, pad + 14, w - pad - 20, pad + 42, 10, TEAL_DIM)

    if kind == 1:
        # 三张协议卡 + 一条出口链
        card_w = (w - pad * 2 - 48) // 3
        for i in range(3):
            x0 = pad + i * (card_w + 24)
            c.round_rect(x0, pad + 96, x0 + card_w, pad + 380, 16, PANEL)
            c.round_rect(x0 + 24, pad + 124, x0 + 24 + card_w // 2, pad + 140, 8, MUTED)
            c.round_rect(x0 + 24, pad + 160, x0 + card_w - 24, pad + 172, 6, LINE)
            c.round_rect(x0 + 24, pad + 188, x0 + card_w - 24, pad + 200, 6, LINE)
            tone = TEAL if i == 0 else (WARN if i == 1 else MUTED)
            c.disc(x0 + 40, pad + 300, 12, tone)
            c.round_rect(x0 + 62, pad + 292, x0 + 62 + card_w // 2, pad + 308, 7, tone)
        # 底部出口链
        c.round_rect(pad, pad + 420, w - pad, pad + 640, 18, PANEL)
        nodes = [pad + 150, w // 2, w - pad - 150]
        for i, x in enumerate(nodes):
            c.round_rect(x - 110, pad + 500, x + 110, pad + 556, 12, TEAL_DIM if i < 2 else LINE)
            if i < len(nodes) - 1:
                c.line(x + 118, pad + 528, nodes[i + 1] - 118, pad + 528, 6, TEAL)
        return c

    if kind == 2:
        # 规则链示意：guard → mark → table → route
        rows = 4
        for i in range(rows):
            y0 = pad + 110 + i * 128
            c.round_rect(pad + 40, y0, w - pad - 40, y0 + 100, 14, PANEL)
            c.round_rect(pad + 72, y0 + 26, pad + 300, y0 + 44, 8, TEXT if i == 0 else MUTED)
            c.round_rect(pad + 72, y0 + 58, w - pad - 120, y0 + 72, 6, LINE)
            tone = TEAL if i == 0 else (TEAL_DIM if i < 3 else LINE)
            c.round_rect(w - pad - 96, y0 + 30, w - pad - 56, y0 + 70, 10, tone)
            if i < rows - 1:
                c.line(w // 2, y0 + 104, w // 2, y0 + 124, 6, LINE)
        return c

    # kind == 3：策略分组（左）+ 观测曲线（右）
    c.round_rect(pad, pad + 96, pad + 520, h - pad, 16, PANEL)
    for i in range(4):
        y0 = pad + 136 + i * 118
        c.round_rect(pad + 28, y0, pad + 492, y0 + 92, 12, BG)
        c.disc(pad + 56, y0 + 46, 12, TEAL if i == 0 else MUTED)
        c.round_rect(pad + 84, y0 + 26, pad + 380, y0 + 44, 8, TEXT if i == 0 else MUTED)
        c.round_rect(pad + 84, y0 + 58, pad + 460, y0 + 70, 6, LINE)
    c.round_rect(pad + 552, pad + 96, w - pad, h - pad, 16, PANEL)
    base_y = h - pad - 80
    pts = [(pad + 600, base_y - 40), (pad + 700, base_y - 150), (pad + 800, base_y - 90),
           (pad + 900, base_y - 260), (pad + 1000, base_y - 200), (w - pad - 70, base_y - 300)]
    for i in range(len(pts) - 1):
        c.line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], 7, TEAL)
    for x, y in pts:
        c.disc(x, y, 10, TEAL)
    c.line(pad + 592, base_y, w - pad - 40, base_y, 4, LINE)
    return c


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".", help="仓库根目录")
    ap.add_argument("--check", action="store_true", help="只校验，不写入")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    app = root / "fnosvpn"
    targets = {
        app / "ICON_256.PNG": icon(256).png(),
        app / "ICON.PNG": icon(256).scale_nearest(64).png(),
        app / "Preview" / "1.png": preview(1).png(),
        app / "Preview" / "2.png": preview(2).png(),
        app / "Preview" / "3.png": preview(3).png(),
    }

    dirty = []
    for path, data in targets.items():
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                dirty.append(path)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"wrote {path.relative_to(root)} ({len(data)} bytes)")

    if args.check:
        if dirty:
            for p in dirty:
                print(f"STALE {p.relative_to(root)}", file=sys.stderr)
            return 1
        print("assets up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
