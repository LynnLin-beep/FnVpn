# 注意！该项目目前不可用！！！

# FnVPN · 飞牛 fnOS 多协议 VPN 中枢

[![CI](https://github.com/LynnLin-beep/FnVpn/actions/workflows/ci.yml/badge.svg)](https://github.com/LynnLin-beep/FnVpn/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-informational.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](https://go.dev)

作者：[LynnLin-beep](https://github.com/LynnLin-beep)　·　把飞牛 NAS 变成一个**能当服务端、也能当客户端**的 VPN 中枢：选协议 → 选角色 → 起停，
再用策略路由决定「哪类流量走哪条隧道」。多隧道并存，不抢默认路由。

桌面端形态是 fnOS 应用（`.fpk`），控制台在浏览器里；数据面直接跑在宿主内核（**不使用 Docker**）。

![概览](fnosvpn/Preview/1.png)

---

## 目录

- [能力与边界](#能力与边界)
- [安装](#安装)
- [快速上手](#快速上手)
- [工作原理](#工作原理)
- [仓库结构（与 FnDepot 规范对应）](#仓库结构与-fndepot-规范对应)
- [开发](#开发)
- [发布流程](#发布流程)
- [安全模型](#安全模型)
- [已知限制](#已知限制)
- [FAQ](#faq)
- [许可](#许可)

---

## 能力与边界

### 已实现（0.1.x）

| 能力 | 说明 |
|---|---|
| **WireGuard 服务端** | 多对端、可选预共享密钥、站点到站点子网、热加对端（`wg syncconf`，不断其它连接）、二维码/配置一次性分发 |
| **WireGuard 客户端** | 全量 / 分流 / 仅内网三档；`Table = off`，路由权归策略引擎 |
| **Plan → Apply → 回滚** | 任何变更先出计划（文件 + 命令 + 规则 diff），`plan_hash` 防「看到 A 执行 B」；失败自动回滚到快照 |
| **策略路由** | 按源 / 目标 / 端口 / 进程（cgroup v2）/ 兜底 分类；候选隧道有序，健康探测 + 故障切换 + 回切（auto/manual/never） |
| **站点到站点** | 对端网段宣告、`no_masquerade`、双向网段冲突检测、陈旧网段精确撤销 |
| **环境体检** | 内核/模块/TUN/转发/nft 后端/端口/cgroup/dnsmasq/路由规则占用，逐项给「能不能跑 + 怎么修」 |
| **安全** | argon2id 口令、会话 + CSRF、登录限流锁定、密钥 AES-256-GCM 落盘、API 全链路脱敏、审计事件 |

### 明确未做（不要误以为有）

- **OpenVPN、IKEv2**：规格里已定义（P3/P4），当前版本**不支持**。
- **NAT / 转发**：策略路由会做出口选择与站点转发放行，但「借 NAS 出海」这类 NAT 场景**未验证**。
- **开机安全网（boot_guard）**：重启后按 `autostart` 拉起与失败自动回滚尚未实现，**不要把开机自启当生产特性**。
- **真机验证**：本仓库的自动测试全部在无 `NET_ADMIN` 环境下跑（DryRun + 黄金文件）。**真隧道从未在本仓库的 CI 中验证过**，上线前请按 [`docs/superpowers/specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md`](docs/superpowers/specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md) 上机核对。

---

## 安装

### 方式 A：应用中心（推荐）

1. 在 fnOS「应用中心 → 设置 → 外部源」添加本仓库的 `fnpack.json` 原始链接（或已托管地址）。
2. 安装 **FnVPN**。
3. **装完即启动**：应用以 root 运行（`run-as: root`），自带看门狗管理进程，不依赖 systemd / sudo / Docker。
   第一次打开控制台时**由你自己设置管理员口令**（≥10 位）；此后每次进入输入该口令。
4. 若你的 fnOS 版本拒绝 root 模式（安装报权限错误或启用失败），退回「root 侧安装」手动一条命令即可。

### 方式 A′：国内网络（推荐用镜像）

`raw.githubusercontent.com` 在国内常被限速或不可达，可直接把下面这个地址加为外部源（jsDelivr 镜像，
内容与仓库一致，实测下载的 fpk 与仓库字节相同）：

```
https://cdn.jsdelivr.net/gh/LynnLin-beep/FnVpn@v0.8.3/fnpack.json
```

`fnpack.json` 里的包路径是相对路径，客户端会按同一基址解析，因此镜像源能完整取到图标、README 与 `.fpk`。
若之后更新版本，把 URL 里的 `@v0.8.3` 换成新 tag（或 `@master` 跟随最新提交，但不建议用于生产）。

### 源地址怎么填 / 报 `code 10300` 怎么办

`code 10300` = 应用中心"获取更新信息"失败，通常是它**取不到源文件**（DNS/网络/超时），
不是包本身的问题。按顺序试下面几个地址（都是同一份 `fnpack.json`，只是入口不同）：

```text
https://cdn.jsdelivr.net/gh/LynnLin-beep/FnVpn@master/fnpack.json      # 一般最快
https://raw.githubusercontent.com/LynnLin-beep/FnVpn/master/fnpack.json
https://cdn.jsdelivr.net/gh/LynnLin-beep/FnVpn@master/fnpack.gh.json   # 内部用 GitHub 绝对地址
```

在 NAS 上自查（能立刻分清是网络还是 JSON 问题）：

```bash
curl -sSI https://cdn.jsdelivr.net/gh/LynnLin-beep/FnVpn@master/fnpack.json | head -3
curl -sS  https://cdn.jsdelivr.net/gh/LynnLin-beep/FnVpn@master/fnpack.json | head -c 200
```

只要源取不到就**别等应用中心**，直接走「方式 B：手动安装 fpk」——它完全不经过源地址。

### 打不开 / 白屏时先看这两样

1. **两个入口**：`FnVPN`（走飞牛统一网关 `/app/fnosvpn`）与 `FnVPN（独立端口）`（`http://<NAS>:8099`）。
   网关有问题时先用后者进去，功能完全相同。
2. **体检报告**：`存储空间1/应用文件/fnosvpn/runtime-report.txt`，含 uid、路径、`app.sock` 权限、
   入口 ID 与 `desktop_applaunchname`、端口状态、TCP 与 socket 两路 `/healthz` 自检、日志尾部。
   `…/app/fnosvpn/healthz` 返回 `{"ok":true,…}` 说明网关已通到进程。

### 方式 B：手动安装 fpk

```bash
# 从 Releases 下载对应架构的 fpk，然后在 NAS 上：
sudo appcenter-cli install-fpk fnosvpn_v0.8.3_amd64.fpk
```

### 方式 C：源码安装

```bash
git clone https://github.com/LynnLin-beep/FnVpn.git && cd fnosvpn
. scripts/dev-env.sh          # 配置 Go 缓存/代理（$HOME 不可写的环境必需）
make build                    # 产物：bin/fnosvpn
sudo scripts/install.sh       # 放二进制/配置/systemd unit + 极窄 sudoers
```

### root 侧安装（fpk 会自动做；失败时手动一次即可）

VPN 数据面需要 `CAP_NET_ADMIN`，而 fnOS 的第三方 fpk 只能以 `run-as: package` 运行
（`run-as: root` 仅对官方合作企业开放）。因此控制面以 root 常驻服务运行，fpk 只负责桌面入口与启停：

```bash
# 安装脚本会做四件事：
#   1. /usr/local/fnosvpn/fnosvpn        二进制
#   2. /etc/fnosvpn/{config.toml,master.key}
#   3. /etc/systemd/system/fnosvpn.service   Type=notify，After=network-online（刻意不进 boot 关键路径）
#   4. /etc/sudoers.d/fnosvpn             仅四条 NOPASSWD：systemctl start|stop|restart|is-active fnosvpn
sudo scripts/install.sh
```

首次启动会生成管理员口令并**只打印一次**：

```bash
journalctl -u fnosvpn --no-pager | grep 初始口令
```

访问 `http://<NAS地址>:8099`。默认只监听 `127.0.0.1`；要从其它机器访问，把
`/etc/fnosvpn/config.toml` 的 `listen` 改成 `0.0.0.0:8099` 后 `systemctl restart fnosvpn`
（建议前置 TLS 反代，见[安全模型](#安全模型)）。

---

## 快速上手

### 1. 让手机连回家（WireGuard 服务端）

1. 「实例 → 新建」→ 协议 **WireGuard** → 角色 **服务端** → 端口 `51820`、网段 `10.181.0.1/24`。
2. 「预览变更」→「应用」。
3. 「对端 → 新增设备」→ 扫描二维码或保存 `.conf`（**只显示一次**）。
4. 手机装 WireGuard App，扫码即连。

### 2. 让 NAS 连上别人的服务端（客户端）

「实例 → 新建」→ 角色 **客户端** → 粘贴服务端给的 `.conf` → 选「全量 / 分流 / 仅内网」→ 应用。

### 3. 分流：只让某些流量走隧道

「分流策略 → 新建」：分类条件（如目标 `192.168.50.0/24`、或进程 `qbittorrent.service`）→
候选隧道按优先级排序 → 探测间隔/阈值 → `on_all_down`：
- **阻断（推荐）**：所有候选都不可用时丢弃（不回明文出口）；
- **直连**：回落到系统默认路由（会在事件里记 warning）。

> 首次上真机建议先用 **直连**，确认探测正常后再切 **阻断**。

---

## 工作原理

```
                    ┌───────────────────────────────────────────────┐
 浏览器 ──HTTP──▶   │ api（REST v1 + SSE + 内嵌 SPA）                │
                    ├───────────────────────────────────────────────┤
                    │ auth（argon2id / 会话 / CSRF / 限流）          │
                    ├───────────────────────────────────────────────┤
                    │ routing（Engine：探测→决策→编译→装载→自检）    │
                    │   ├─ policy   纯函数：策略编译 / 规则集渲染    │
                    │   ├─ netctl   原子装载：快照→nft -c→nft -f     │
                    │   ├─ probe    绑接口+SO_MARK 的 ICMP/TCP 探测  │
                    │   └─ control  Plan/Apply/Rollback + 快照       │
                    ├───────────────────────────────────────────────┤
                    │ driver（wireguard 已实现；openvpn/ikev2 规划） │
                    ├───────────────────────────────────────────────┤
                    │ exec（唯一副作用通道：Live / DryRun + argv 白名单）│
                    └───────────────────────────────────────────────┘
```

几个关键设计（都写进了[规格](docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md)）：

- **标识空间单一来源**：`mark = 0x5600|idx`、`table = 1000+idx`、`ip rule` 优先级 `10000+idx`、接口 `fnv-wg<idx>`；
  `ip rule` 的 fwmark **必须全掩码 `0xffff`**（用 `/0xff00` 会让首条规则吃掉全部 `0x56xx`）。
- **管理面永不入隧道**：编译期三维守卫（目标/源/进程）+ 运行期 mark 链首三条豁免 + 探测时 `ip route get ... mark` 自检。
- **变更可回滚**：装载前快照（nft 文本 + `ip -j rule/route`），回滚与表定义在**同一个 nft 脚本**里原子提交。
- **DryRun**：`--exec-mode=dry-run` 下所有副作用只记录不执行，整套 API/状态机/UI 可在任意 Linux 上验证。

---

## 仓库结构（与 FnDepot 规范对应）

本仓库同时是**源码项目**和**fnOS 外部源**，仓库级约定对齐 [EWEDLCM/FnDepot](https://github.com/EWEDLCM/FnDepot)：

| FnDepot 约定 | 本仓库对应 | 说明 |
|---|---|---|
| 根 `fnpack.json`（schema v2 外部源） | ✅ 根 `fnpack.json` | `apps.fnosvpn`，`platform: [x86, arm]` |
| `<appid>/ICON.PNG`、`ICON_256.PNG` | ✅ `fnosvpn/` | 由 `scripts/gen-assets.py` 确定性生成 |
| `<appid>/Preview/*.png` | ✅ `fnosvpn/Preview/1..3.png` | 目前是**示意图**，发布前请替换为真机截图 |
| `<appid>/README.md`（商店详情页） | ✅ `fnosvpn/README.md` | 应用描述/端口/权限/限制 |
| `<appid>/fpk/*.fpk` | ✅ `fnosvpn/fpk/` | 由 `scripts/build-fpk.sh` 产出 |
| `scripts/` + `.github/workflows/` | ✅ | 构建脚本 + CI/Release |
| `valid_sources.txt` + `scripts/generate_sources.py` | ❌ 未采用 | 那是 FnDepot 自己「汇总别人的源」用的，本项目是单应用源 |
| 上游仓库命名 `Fn` + 产品词 | 建议仓库名 **`FnVpn`**，应用 id `fnosvpn` | 应用 id 已固化在配置/路径里，改名需同步迁移 |

源码布局（Go 惯例，未塞进 `fnosvpn/` 以免 import 路径变丑）：

```
cmd/fnosvpn/          CLI 入口（serve / doctor / genkey / version）
internal/
  exec/               唯一副作用通道（Live/DryRun + argv 白名单 + 环境隔离）
  domain/             领域模型与标识空间常量（marks.go 是唯一来源）
  store/              SQLite + 迁移 + 仓储（含 policies/policy_hops）
  secrets/            AES-256-GCM 主密钥封存
  auth/               argon2id / 会话 / CSRF
  driver/wireguard/   渲染、导入、Driver（openvpn、ikev2 预留）
  probe/              绑接口 + SO_MARK 的 ICMP/TCP 探测
  policy/             纯函数：分类器、编译、nft/ip 渲染、守卫
  netctl/             原子装载、回滚、观测、路由自检
  routing/            Engine + State（探测→决策→装载）
  control/            Plan/Apply/Rollback + 快照
  api/                REST v1 + SSE + 中间件
  app/                装配（serve 用）
  web/                go:embed 的前端产物
web/                  前端源码（Vite + Preact + TS）
packaging/
  fpk/                manifest / config / cmd / wizard / ui（打包用）
  systemd/            fnosvpn.service
scripts/              gen-assets / build-fpk / install / uninstall / dev-env / rename-module
docs/superpowers/     规格、实施计划、真机验收清单
fnosvpn/              应用商店资产 + fpk 产物（FnDepot 约定）
testdata/golden/      黄金文件（WireGuard 配置、nft 规则集、路由命令序列）
```

---

## 开发

```bash
. scripts/dev-env.sh        # Go 缓存放仓库 .cache/，并设置可用代理（受限环境必需）
make build                  # bin/fnosvpn
make test                   # go test ./... -count=1
go test -tags=e2e ./internal/api   # 端到端旅程
make web                    # 前端构建并覆盖 internal/web/dist（必须一起提交）
make assets                 # 重新生成图标/示意图
make fpk                    # 打 .fpk（需 go；有 fnpack 时用官方工具）
```

本地跑一套完整产品（不需要任何网络权限）：

```bash
bin/fnosvpn serve --exec-mode=dry-run \
  --data-dir .cache/dev --master-key .cache/dev/master.key \
  --listen 127.0.0.1:8099
# 首次会打印一次性管理员口令；也可在 config.toml 里设 dev_admin_password
```

`GOOS=darwin go build ./...` 只验证编译（探测实现在 linux 文件里，其它平台返回 `ErrUnsupportedPlatform`）。

---

## 发布流程

**产物可复现的约定**：CI 固定 **Go 1.23.4** 与 **Node 24**；打包一律 `--no-web`（用已提交的
`internal/web/dist`），版本号唯一来源是 `scripts/version.sh`（读 `fnpack.json`）。
因此「源码构建出的 fpk」与「仓库内提交的 fpk」必须字节一致，CI 会比对，不一致即失败；
Release 不再重新构建，只校验哈希后发布仓库内的 fpk —— 保证 **仓库产物 == Release 资产**。


1. 改 `packaging/fpk/manifest` 与 `fnpack.json` 的版本号（保持一致）。
2. 本地验证：`make test && (cd web && npm ci && npm run build) && make fpk`。
3. 更新 `fnpack.json` 的 `releases.<version>.packages.{x86,arm}`：`download_url`、`sha256`、`size`（脚本会打印）。
4. 打 tag 并推送：`git tag v0.8.3 && git push origin v0.8.3` → Release 工作流跑测试、打双架构 fpk、创建 Release。
5. 若仓库归属变化，先跑一次：`scripts/rename-module.sh github.com/<you>/<repo>`。

---

## 推送到 GitHub

```bash
# 1) 若仓库归属不是 github.com/LynnLin-beep/FnVpn，先一次性改写模块路径
scripts/rename-module.sh github.com/<you>/<repo>

# 2) 建空仓库后关联并推送（默认分支 master）
git remote add origin git@github.com:<you>/<repo>.git
git push -u origin master

# 3) 打首个版本标签，触发 Release 工作流（跑测试 → 打双架构 fpk → 创建 Release）
git tag v0.8.3 && git push origin v0.8.3
```

推送前建议自检（CI 会做的事，本地都能跑）：

```bash
. scripts/dev-env.sh
go vet ./... && go test ./... -count=1 && go test -tags=e2e ./internal/api
(cd web && npm run typecheck && npm run test && npm run build)
python3 scripts/gen-assets.py --check
scripts/build-fpk.sh --version 0.1.0 --arch all   # 与 fnpack.json 的 sha256/size 对得上
```

> 仓库名建议 `FnVpn`（对齐 FnDepot 的 `Fn` + 产品词命名），应用 id 保持 `fnosvpn`。

## 安全模型

| 面 | 做法 |
|---|---|
| 特权 | 控制面 root（systemd），fpk 壳仅四条 `systemctl` sudoers 命令；**不用 setuid** |
| 命令执行 | `internal/exec` 是唯一通道：argv 数组、绝对路径白名单、禁 shell 元字符、不继承父环境（挡 `LD_PRELOAD`） |
| 密钥 | 私钥/PSK AES-256-GCM 落盘（`master.key` 0600），API 全链路脱敏，客户端私钥只在创建响应出现一次并记审计 |
| 认证 | argon2id（畸形 hash 会被拒绝而不是放行）、会话 + 双提交 CSRF、失败锁定 + 限流、可选只读会话 |
| 网络面 | 管理端口永不被策略命中（编译期拒绝 + 运行期豁免 + `ip route get ... mark` 自检） |
| 失败安全 | 预检失败零变更；装载失败按快照回滚（单事务）；未观测状态拒绝在未知叠加 |

**已知风险**（详见[规格 §18](docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md)）：

- 管理口默认只监听回环；对外监听请前置 TLS，否则口令与会话明文过网。
- 若把 `listen` 设为 `0.0.0.0` 且不做反代，请至少设置强口令并开启 2FA（规划中）。
- 「全部流量走隧道」类策略依赖探测目标可达；探测目标不在隧道 AllowedIPs 内会被编译期拒绝（`PROBE_TARGET_UNREACHABLE`）。

---

## 已知限制

1. **真隧道未在 CI 验证**：无 `NET_ADMIN`、无 gcc（`-race` 不可用）、无浏览器。真机清单见 [`docs/superpowers/specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md`](docs/superpowers/specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md)。
2. **仅 WireGuard**：OpenVPN / IKEv2 未实现。
3. **无 boot_guard**：重启后不会自动拉起，失败也不会自动回滚。
4. **IPv6**：站点路由只处理 IPv4；IPv6 前缀会被跳过并告警。
5. **`fnpack` 未内置**：CI 用 compat 模式按官方布局组装 fpk；上架前建议用官方 `fnpack` 重打。

---

## FAQ

**Q：为什么不能像别的应用一样直接装？**
A：VPN 数据面要改路由/防火墙（`CAP_NET_ADMIN`），而 fnOS 不给第三方 fpk 这个权限。所以拆成「root 服务 + package 壳」。

**Q：装了之后打不开 8099？**
A：默认只监听 `127.0.0.1`。改 `/etc/fnosvpn/config.toml` 的 `listen = "0.0.0.0:8099"` 后重启服务。

**Q：会不会把我锁在外面？**
A：管理面有三维守卫 + 运行期豁免 + 自检；但首次上真机仍建议保留一个物理/带外入口，并先跑 `fnosvpn doctor`。

**Q：能同时连多个 VPN 吗？**
A：可以。每条隧道独立接口、独立路由表、独立 mark，按策略选择出口——不会被后者“抢默认路由”。

---

## 许可

[MIT](LICENSE)。第三方组件许可见 `go.mod` 与 `web/package.json`。
