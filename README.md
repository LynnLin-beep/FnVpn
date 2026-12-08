# fnosvpn

在飞牛 NAS（fnOS）上把「设备接入」这件事做对的 VPN 中枢：一个管理进程 + 一个内嵌的
Web 控制台，负责生成配置、下发到数据面、并把每一次变更记录成可回滚的「代」。

当前实现的阶段是 **P0（基础骨架）+ P1（WireGuard 设备接入）**。P1 的目标很窄也很明确：
**让手机/笔记本通过 WireGuard 安全地连回 NAS 本身**。其它协议、NAT、开机自愈都在后续阶段
（见文末路线），本仓库不宣称它们可用。

---

## 现在能做什么（P1 能力）

- **一条命令起服务**：`fnosvpn serve`，管理与控制面同进程，控制台由 `go:embed` 打进二进制，
  不需要单独的 web 服务器、不依赖外网资源（离线可用）。
- **WireGuard 服务端实例**：创建实例时自动生成密钥、分配隧道编号（接口名 `fnv-wg<N>`、
  mark、路由表都按编号隔离），密钥经主密钥（AES-GCM）加密后落库，**任何接口都不回显**。
- **变更即计划**：`/plan` 给出「要写哪些文件、要跑哪些命令」的完整预览；`/apply` 必须带上
  这份计划的哈希，配置在预览之后被别人改过就返回 `409 PLAN_STALE`，绝不「将就着执行」。
- **代际与回滚**：每次成功应用推进一代并留快照；`/rollback` 回到上一代，应用失败时后端会
  **先真的回滚再回话**（`APPLY_ROLLED_BACK` / `APPLY_ROLLBACK_FAILED` 两种结论分得很清楚）。
- **对端（客户端）配置**：新增对端返回一份客户端 `.conf` + 二维码，**只显示一次**
  （P1 不持久化客户端私钥，`/bundle` 恒 501）。默认全量模式（`AllowedIPs = 0.0.0.0/0, ::/0`）。
- **Web 控制台**：登录 / 概览（体检摘要 + 实例表）/ 实例新建向导 / 实例详情（状态、观测、
  计划预览、应用、启停、回滚、对端管理）/ 体检明细。
- **环境体检（doctor）**：内核模块、`/dev/net/tun`、`wg` 二进制、IP 转发、nft、端口占用、
  cgroup v2、dnsmasq、磁盘空间，逐项给出 `ok/warn/fail` 与「建议」。
- **审计事件**：`/events`（分页）与 `/events/sse`（心跳），记录创建/应用/停用/回滚/删除/对端变更，
  以及两类敏感动作：登录成功与失败（`kind=audit`，明细只含 IP 与原因、**绝不含口令**）、
  一次性导出客户端凭据（`peer.key_exported`）。
- **DryRun（模拟）执行模式**：命令不真的执行、文件写到影子根，但走完整的业务逻辑与状态机。
  DryRun 下接口一律自报 `simulated: true`；拿不到可信观测时自报 `unobserved: true`，
  **不会把「没观测到」说成「不存在」**。

## 明确的能力边界（P1 不做，别当它是成品）

| 不做 | 说明 | 计划 |
| --- | --- | --- |
| **NAT / 转发** | 服务端只让客户端访问 **NAS 自身**；不能借 NAS 出海，也访问不到 LAN 里的其他机器 | P2 策略路由引擎 |
| **OpenVPN / IKEv2** | 控制台的协议卡里这两项是「后续阶段」，点不动；后端也只接受 `wireguard` | P3 / P4 |
| **boot_guard** | 重启后不会自动拉起隧道；P1 **不允许**把「开机自启」当特性宣传 | P5 |
| **客户端私钥持久化** | 只显示一次，`GET .../bundle` 返回 501；丢了只能删对端重建 | P1.1 |
| **改名** | `PATCH /profiles/{id}` 只改规格；改名返回 `422 NAME_IMMUTABLE`（编号与配置路径按实例固定） | 后续 |
| **多用户 / 角色** | 只有「管理员口令」一个身份；只读能力由会话属性（`readonly`）表达 | P5 |
| **指标 / 备份 / 安装包** | 没有 Prometheus 指标、没有迁移包、没有 `install.sh` / systemd / fpk 壳 | P5 |

### 真隧道未在本机验证（必须知道）

本开发机**没有 `NET_ADMIN`、没有 `wg`、没有 root**，所以：

- 全部验证都是 **DryRun + 黄金文件 + 端到端 API 旅程**（`go test -tags=e2e`），
  即「配置渲染、计划、幂等、回滚、状态语义」都是真的在跑，**只有最后一步 `wg-quick up`
  没有真的执行过**。
- 因此本仓库**不声称**「已经在真机上跑通隧道」。真机验收清单见设计规格
  [`docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md`](docs/superpowers/specs/2026-12-07-fnos-multi-vpn-platform-design.md)
  的 §16.4；在真机上必须先打开控制台的「体检」页，确认 `tun`、`wg`、转发、nft 全部 `ok`，
  再切 `--exec-mode=live`。

---

## 构建

需要 **Go 1.22+**；只有重建前端时才需要 **Node 20+ / npm**。

```bash
make build          # go build -trimpath -o fnosvpn ./cmd/fnosvpn
./fnosvpn version
```

等价的裸命令：

```bash
go build -trimpath -o fnosvpn ./cmd/fnosvpn
```

### 重建前端（`web/` → `internal/web/dist/`）

控制台是 **Vite + Preact + TypeScript**，产物必须落到 `internal/web/dist/` 并被提交
（`internal/web/embed.go` 用 `//go:embed all:dist`，`go build` 在**构建期**读取它）。

```bash
make web            # cd web && npm ci && npm run build，然后同步到 internal/web/dist/
# 手工等价：
cd web && npm install && npm run build && cd ..
rm -rf internal/web/dist && mkdir -p internal/web/dist && cp -r web/dist/. internal/web/dist/
```

- 保存 `internal/web/dist/` 的产物是刻意的：这样 `go build` 不依赖 Node，任何人 checkout 后
  都能直接编译出带控制台的二进制。SPA 的构建产物就位于 `internal/web/dist/`，由 `npm run build`
  生成、随二进制一起嵌入（`internal/web/embed.go` 的 `//go:embed all:dist`）；`internal/web/dist/`
  里没有可用的 `index.html` 时，`go test ./internal/api` 的 `TestStaticSPAServed` 会直接报红。
- 若 `$HOME` 不可写（容器/CI 常见），把 npm 缓存指到仓库内：

  ```bash
  export npm_config_cache="$PWD/.cache/npm"   # .cache/ 已被 .gitignore 忽略
  ```

### 本机没有 Go 时（工具链准备）

项目只依赖标准工具链，任何 Go 1.22+ 都可以：

```bash
# 官方便捷方式之一（Linux/amd64）
curl -fsSL https://go.dev/dl/go1.22.12.linux-amd64.tar.gz | tar -C /usr/local -xz
export PATH="/usr/local/go/bin:$PATH"
export GOPATH="$PWD/.cache/gopath" GOCACHE="$PWD/.cache/build"
go build ./...
```

- 内网环境可设 `GOPROXY=https://goproxy.cn,direct`；模块依赖不包含 cgo，
  `CGO_ENABLED=0` 可以直接编（本项目的 SQLite 用的是纯 Go 的 `modernc.org/sqlite`）。
- 本开发机上确实存在一个临时环境脚本 `/tmp/fnosvpn-env.sh`（导出 `PATH`/`GOPATH`/`GOCACHE`
  等），但它是**机器临时文件、不是项目资产**，别写进脚本或文档依赖它；上面那套通用做法才是可复现路径。

---

## 启动（DryRun）

```bash
cat > ./config.toml <<'EOF'
listen = "127.0.0.1:8099"
exec_mode = "dry-run"
log_level = "info"
EOF

mkdir -p ./.tmp/data
./fnosvpn serve \
  --config ./config.toml \
  --data-dir ./.tmp/data \
  --exec-root ./.tmp/dryroot \
  --master-key ./.tmp/master.key
# 浏览器打开 http://127.0.0.1:8099
```

`--exec-mode=dry-run` **必须**有影子根（`--exec-root` 或 `data_dir/dryroot`）：
空根会让所有写操作因路径不安全而失败，启动时就会报错，避免「看起来在跑、其实什么都没写成」。

### 管理员口令是怎么来的（首次启动引导）

顺序固定、不可跳步（实现见 `internal/app`）：

1. 库里已有口令哈希 → **什么都不做**（绝不覆盖：否则一次重启就能改掉管理员口令）。
2. 没有哈希，且 `config.toml` 里有 `dev_admin_password` → 用它，**不打印**（开发/CI 用）。
3. 没有哈希也没有 `dev_admin_password` → 生成 16 位随机口令，**只往 stderr 打印一次**：

   ```
   fnosvpn: 已生成管理员口令（只显示一次，请立即保存）：xxxxxxxxxxxxxxxx
   ```

   库里只有哈希，丢了只能删除数据库中的 `admin.password_hash` 重新引导。

两个进程同时首启也只有一个赢家（`INSERT … ON CONFLICT DO NOTHING`），抢输的一方不会打印
自己那份口令——因此「打印出来的那一串」永远是真正生效的那一串。

### 常用参数

| flag | 默认 | 说明 |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8099` | 管理面监听地址（默认只听本机；需要远程访问请走反向代理） |
| `--data-dir` | `/var/lib/fnosvpn` | 状态库、主密钥、dry-run 影子根、快照 |
| `--exec-mode` | `live` | `live` 真执行 / `dry-run` 只记账 |
| `--exec-root` | `data_dir/dryroot` | DryRun 影子根（逃逸防护：不会写到根之外） |
| `--master-key` | `/etc/fnosvpn/master.key` | 主密钥文件（0600，首次启动自动生成） |
| `--trust-proxy` | `false` | 是否采信 `X-Forwarded-For`（只在自有反向代理之后开） |
| `--log-level` | `info` | `debug/info/warn/error`（日志只写 stderr，绝不含密钥/口令） |

### 第一次点开控制台

1. 用上面的口令登录（连续输错会临时锁定该来源 IP）。
2. 「体检」页确认没有 `fail` 项（DryRun 下部分项会标「模拟数据」）。
3. 「实例 → 新建实例」选 WireGuard 服务端，填名称、监听端口、隧道网段 → 创建。
4. 实例详情页「预览变更」看计划（文件 + 命令），再「应用」。
5. 「生成配置」新增一个对端：**那一刻**会给出二维码与客户端配置文本，只显示一次，请立即保存。
6. 客户端导入配置后即可连回 NAS 自身（P1 边界：仅 NAS 自身）。
7. 不再需要的实例用详情页「删除实例」：**会先停接口再删配置**，隧道编号不回收，快照目录一并清理。

左下角/顶部的 **「模拟模式 · 未接真实数据面」** 角标表示当前是 DryRun：
所有写操作都写进了影子根，命令没有真的执行。只读会话会额外显示「只读会话」并禁用所有写按钮。

---

## 前端开发

```bash
cd web
npm install
npm run dev      # http://127.0.0.1:5173，/api 已代理到 127.0.0.1:8099
```

- `npm run build` 会先跑 `tsc --noEmit`，类型不过就不出版本。
- 前端的三条硬约束：**不存储/不回显任何私钥与 PSK**（对端配置只在创建响应里展示一次）、
  **所有写操作带 `X-CSRF-Token`**、**401 一律回登录页**。
- 状态语义在 UI 上是硬要求：`dry_run` 必须显示「模拟模式」角标；`unobserved` 必须显示
  「未观测」而不是「不存在」。

---

## API 一览

所有接口前缀 `/api/v1`，请求/响应均为 JSON。除 `auth/login` 外都需要会话 Cookie
（`HttpOnly` + `SameSite=Strict`）。**写方法**（POST/PATCH/DELETE）还需 `X-CSRF-Token`
（token 来自登录响应或 `GET auth/me` 的 `csrf` 字段）；只读会话下的写操作返回
`403 READONLY_SESSION`，缺/错 token 返回 `403 CSRF_INVALID`。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/auth/login` | 口令登录；返回 `csrf`、`readonly`、`version`、`dry_run` |
| POST | `/auth/logout` | 结束会话（写方法：需 CSRF；只读会话**可**登出——登出不算业务写） |
| GET | `/auth/me` | 会话元数据（`readonly` / `csrf` / `version` / `dry_run` / `expires`） |
| GET | `/system/doctor` | 环境体检报告（`checks[]` / `overall` / `simulated`） |
| GET | `/profiles` | 实例列表（不含 spec、不含任何密钥） |
| POST | `/profiles/validate` | 预检：只回 `issues[]`，不落库（失败也是 200） |
| POST | `/profiles` | 创建实例；响应带 `plan.hash`（可直接 apply） |
| GET | `/profiles/{id}` | 实例详情（含**非敏感** spec；`enabled` 随 apply/enable/disable 同步） |
| PATCH | `/profiles/{id}` | 修改规格（改名 422、换服务端私钥 422；不给 `iface` 就不会被清空） |
| DELETE | `/profiles/{id}` | 删除实例：先停接口 → 删库 → 归还编号（编号不回收）→ 清理快照目录（失败只留 `warning` 事件，不阻断）→ 审计 `profile.deleted`；不存在 → `404` |
| GET | `/profiles/{id}/status` | 实测观测：`probe.present/unobserved/simulated` 三态 |
| POST | `/profiles/{id}/plan` | 生成变更计划（纯计算：不写盘、不跑命令；因此不要求 CSRF） |
| POST | `/profiles/{id}/apply` | 应用计划，body `{"plan_hash":"…"}`；哈希不符 → `409 PLAN_STALE` |
| POST | `/profiles/{id}/enable` | 启动（重建接口） |
| POST | `/profiles/{id}/disable` | 停止（幂等） |
| POST | `/profiles/{id}/rollback` | 回到上一代快照 |
| GET | `/profiles/{id}/peers` | 对端列表（公钥/隧道地址，无 PSK、无私钥） |
| POST | `/profiles/{id}/peers` | 新增对端；**唯一一次**返回 `config_text` + `qr_png`（data-uri） |
| DELETE | `/profiles/{id}/peers/{pid}` | 删除对端（已下发配置立刻失效） |
| GET | `/profiles/{id}/peers/{pid}/bundle` | P1 恒 `501 BUNDLE_UNAVAILABLE` |
| GET | `/events?since=&limit=` | 审计事件（增量拉取） |
| GET | `/events/sse` | 事件心跳（SSE，5s 一帧） |

错误信封统一为：

```json
{ "error": { "code": "PLAN_STALE", "message": "配置已变化，计划已过期", "hint": "请重新预览后再应用", "trace_id": "…" } }
```

`code` 是稳定契约（前端按它分支），`hint` 是「下一步做什么」。填表类失败另外走
`{ "issues": [ { "field": "…", "code": "…", "severity": "error|warning", "message": "…", "hint": "…" } ] }`。

常见 `code` → 动作：

| code | HTTP | 怎么办 |
| --- | --- | --- |
| `AUTH_BAD_CREDENTIALS` | 401 | 口令错 |
| `AUTH_LOCKED` | 429 | 等 `hint` 里的时长后重试 |
| `CSRF_INVALID` | 403 | 刷新页面重新登录（token 与会话不匹配） |
| `READONLY_SESSION` | 403 | 当前会话只读，换可写会话 |
| `PLAN_STALE` | 409 | 重新预览（控制台会自动刷新预览并提示） |
| `NO_SNAPSHOT` | 409 | 先成功应用一次，才有可回滚的代 |
| `IP_EXHAUSTED` / `DUPLICATE_NAME` | 409 | 换网段/删闲置对端，或换对端名称 |
| `ENDPOINT_REQUIRED` | 422 | 显式提供 `endpoint`（如 `vpn.example.com:51820`） |
| `PROBE_UNKNOWN` | 502 | 拿不到可信观测：看 `hint`，界面显示「未观测」而非「不存在」 |
| `APPLY_ROLLED_BACK` | 502 | 已自动回滚到上一代，可直接重试 |
| `APPLY_ROLLBACK_FAILED` | 503 | 需要人工介入（`hint` 里有两次错误摘要） |

---

## 测试

```bash
go build ./... && go vet ./...
go test ./... -count=1                    # 单元/集成（默认不跑 e2e）
go test -tags=e2e ./internal/api -run TestJourneyDryRun -v   # DryRun 端到端旅程
make test                                 # = go test -race ./...
```

`make test` 会加 `-race`，需要 C 工具链；本机没有 gcc 时用 `go test ./...` 即可
（本项目全程 `CGO_ENABLED=0`）。

前端还有一条不依赖浏览器的检查（`web/`）：

```bash
cd web && npm run check:issues    # 断言"200 + issues"（预检）路径会被渲染、severity 着色、空态不渲染
```

它需要 **Node ≥ 22.6**：脚本用 Node 的 type stripping 直接跑 `.mts`，Node 20 会因
`unknown file extension` 报错。降级方式：显式加 flag
`node --experimental-strip-types scripts/check-issues.mts`，或直接跳过该脚本——
它覆盖的判据仍由 `tsc --noEmit`（`npm run build` 必跑）与人工点开「预检」验收兜住。

端到端旅程（`internal/api/e2e_test.go`，`//go:build e2e`）走的是真实 HTTP 处理器：

登录 → 体检 → 建 WireGuard 服务端 → 计划 → 应用 → 加对端（断言
`AllowedIPs = 0.0.0.0/0`）→ 再计划（断言出现 `wg syncconf`）→ 应用（留快照）→
停 → 回滚（断言回到上一代哈希）→ 观测（断言 `simulated:true` + `unobserved:true`）→
`/auth/me` 仍是 `dry_run:true` → 事件流里有 `profile.created/peer.added/…`。

---

## 安全模型（这些是硬约束，不是建议）

- **私钥只在 0600 配置与快照里**；规格与 PSK 经主密钥 AES-GCM 加密封库，任何 API 响应、
  日志、事件、错误串都不含密钥材料（外部命令的 stderr 回显会先打码）。
- **客户端配置只出现一次**：P1 不持久化客户端私钥，重复导出等于给已发出的配置开后门。
- **写操作必须有 CSRF token**，Cookie 是 `HttpOnly + SameSite=Strict`；跨站表单提交无法借用会话。
- **计划哈希是硬约束**：用户看到的是 A，执行的必须是 A。
- **DryRun 不撒谎**：`simulated` / `unobserved` 两个位如实上报，绝不把「没看见」说成「不存在」。

---

## 目录结构

```
cmd/fnosvpn/          CLI（serve / genkey / version）
internal/api/         HTTP 层（路由、中间件、handlers、e2e 旅程）
internal/app/         装配：配置 → store/sealer/executor/控制面 → server
internal/auth/        口令哈希、会话、锁定与限流
internal/control/     控制面：计划、哈希、应用、快照、回滚
internal/doctor/      环境体检
internal/domain/      领域模型与校验（Profile/Peer/Spec/Issue）
internal/driver/      数据面驱动（wireguard：配置渲染与命令）
internal/exec/        副作用通道（live / dry-run）
internal/pki/         WireGuard 密钥生成
internal/probe/       只读观测（wg show dump，三态语义）
internal/secrets/     主密钥与 Sealer（AES-GCM）
internal/store/       SQLite（modernc，纯 Go）：实例、对端、事件、设置
internal/web/         内嵌控制台（embed dist + SPA）
web/                  前端源码（Vite + Preact + TS）
```

## 后续路线（不在 P0/P1 范围内）

| 阶段 | 内容 |
| --- | --- |
| P1.1 | 客户端私钥加密落库、`/bundle` 真正可用、密钥轮换 |
| P2 | 策略路由引擎（nft / ip rule / 健康检查 / failover）+ site-to-site |
| P3 | OpenVPN（PKI/CA/CRL/management） |
| P4 | IKEv2（PSK / EAP-MSCHAPv2 / EAP-TLS + 四平台分发包） |
| P5 | 运维面（指标 / 审计 / 备份迁移 / DNS 四档 / install.sh / systemd / fpk 壳） |
| P6 | 打磨（i18n / 文档 / 图标 / 真机验收清单） |
