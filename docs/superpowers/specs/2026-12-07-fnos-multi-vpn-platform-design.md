# fnosvpn — 飞牛 fnOS 多协议 VPN 中枢 · 设计规格

- 状态：Draft v1（待评审）
- 日期：2026-12-07
- 目标平台：fnOS（Debian 12 / kernel 6.6-trim 系）×86_64 优先，arm 次之
- 交付形态：root 安装脚本 + systemd 服务（主）；极窄 sudo 授权的 fpk 外壳（次）
- 明文约束：**不使用 Docker**，数据面直接运行于宿主内核

---

## 1. 背景与目标

fnOS 用户在 VPN 上的真实痛点不是"没有工具"，而是：

1. 协议各有一套手工流程（WireGuard 手写 conf、OpenVPN 拼 PKI、IKEv2 配 strongSwan），没有统一入口；
2. "当服务端"和"连别人的服务端"是两件事，配置语言完全不同，切换成本高；
3. 多个 VPN 并存时，路由互相踩踏 —— 谁抢默认路由、谁把 NAS 管理口弄断，全靠人肉试错；
4. 装错一次就可能让飞牛开机卡死（社区已有多起 apt 装 wireguard 后无法启动的案例）。

**目标**：一个统一控制面，把「选协议 → 选角色（服务端/客户端）→ 启停 → 分流」收敛为可撤销的几次点击；同时把多隧道并存做成**策略路由**（软路由语义），而不是互斥。

**可度量的成功标准（v1 验收口径）**

| # | 标准 | 验证方式 |
|---|---|---|
| S1 | 同一台机上 WireGuard(服务端) + OpenVPN(客户端) + IKEv2(服务端) 同时在线，各自的虚拟网卡、路由表、NAT 规则互不破坏 | 真机：`ip -br a`、`ip rule`、`nft list table inet fnosvpn`、三协议各自握手成功 |
| S2 | 一条隧道掉线后，指定流量在 **≤5 秒（目标 ≤2 秒）** 内切到备用隧道，恢复后按策略回切 | 真机：kill 主隧道进程，观察 `ip route get ... mark` 与连接连续性 |
| S3 | 任何一次变更都能一键回滚到变更前快照（规则/配置/路由） | 在 UI 点回滚，比对 `nft list ruleset` 与文件哈希 |
| S4 | 非特权环境（无 NET_ADMIN）下，整套 API/UI/状态机可完整驱动并自证一致 | 本仓 CI：`--exec-mode=dry-run` 端到端测试套件全绿 |
| S5 | 安装/升级/卸载不写 rc.local、不改飞牛自身脚本；卸载后宿主网络恢复原状 | 真机：安装前后 `diff` 关键路径；卸载后 `ip_forward`/`nft`/`resolv.conf` 还原 |

---

## 2. 约束与已核实事实

| 事实 | 来源/证据 | 对设计的影响 |
|---|---|---|
| fnOS 底层 Debian 12，内核 6.6.x-trim | 社区实机 `uname -a` / `os-release` | 可用 nftables、cgroup v2、policy routing、现代 OpenVPN 2.6、strongSwan 5.9 |
| fpk 应用默认 `run-as: package`；`run-as: root` 仅官方合作企业可发布 | fnOS 开发者指南「五、应用权限」 | 第三方拿不到 root 身份 → 数据面不能寄生在 fpk 应用内 |
| fpk 提供 `install_*`/`upgrade_*`/`cmd/main` 生命周期、`wizard/*` 向导、`service_port`、桌面入口 | 同上 | fpk 可作为「壳」：入口 + 启停 + 首次配置向导 |
| 社区案例：新版 fnOS 装 wireguard 后重启卡死（rc.local 监控脚本 + wg 开机自启） | 飞牛论坛帖 | 必须：不碰 rc.local、开机路径零阻塞、boot_guard 自动回滚 |
| 宿主可能缺少 `wireguard` 内核模块 | 无法离线断言（trim 内核裁剪未知） | 必须：模块探测 + 用户态 `wireguard-go` 兜底 |
| fnOS 自带防火墙（可能用 nft 或 iptables-legacy） | 存在「防火墙」应用 | 必须：探测后端，规则只写自有 `inet fnosvpn` 表，不 flush 他人表 |
| 本开发机无 effective CAP_NET_ADMIN、无 docker socket、`unshare -n` 被拒 | 实测 `capsh --print`、`unshare -n` | 真隧道无法在本机验证 → dry-run 执行器 + 真机验收清单是硬需求 |

**结论性判断**：这套东西的价值一半在协议本身，一半在「在 NAS 上不出事」。因此**环境体检、变更快照/回滚、开机安全网**与协议功能同等优先级，不是"后续优化"。

---

## 3. 范围

### 3.1 v1 做（全部"深做"）

- **WireGuard**：服务端（多对端、预共享密钥、静态 IP、站点到站点、热加对端不重启、配额）、客户端（导入 `.conf`、全量/分流/自定义 AllowedIPs）、二维码、配置导出。
- **OpenVPN**：服务端（自建 CA、服务端/客户端证书、CRL 吊销、`tls-crypt`、AEAD、每客户端静态 IP、`duplicate-cn` 开关、management 实时状态、踢人）、客户端（导入 `.ovpn` 含内联证书、账号密码认证、`route-nopull` 由我方接管路由）、客户端分发包导出。
- **IKEv2（strongSwan/charon）**：服务端（PSK / EAP-MSCHAPv2 / EAP-TLS 三种远端认证、虚拟 IP 池、多 proposal、MOBIKE、DPD、`send_cert` 兼容 Windows）、客户端（证书/PSK/EAP 导入、按用户生成 `.mobileconfig`/`.sswan`/Windows 命令/`swanctl.conf`）、证书全生命周期（签发/导出 p12/吊销）。
- **策略路由引擎**：五维分类（源/目标/端口/进程 cgroup/兜底）× 有序候选隧道 × 健康探测 × 故障切换与回切。
- **统一观测**：三协议状态归一、流量采样、事件与审计、SSE 实时推送。
- **运维面**：环境体检、变更快照与回滚、备份/恢复（加密）、升级迁移、卸载清理。
- **交付**：root 安装脚本 + systemd；fpk 外壳（窄授权 sudoers）。

### 3.2 v1 不做（YAGNI，明确记录）

| 不做 | 理由 |
|---|---|
| 多用户/RBAC 矩阵、租户隔离 | NAS 单人/小团队场景，单管理员 + 只读口令足够；复杂度收益比差 |
| 多节点集群、集中管控、SD-WAN 编排 | 属于另一代产品 |
| L2TP/IPsec、PPTP、SoftEther、Shadowsocks 等第四协议 | 驱动层留好扩展点，v1 不摊薄质量 |
| 计费、配额计费、审计合规报表 | 非目标用户需求 |
| DoH/DoT 代理链 | 与 VPN 路由正交，容易做坏 DNS |
| 移动端 App | 用系统原生 VPN 客户端 + 分发包（QR/mobileconfig）即可 |
| 容器化部署 | 用户明确排除 |

---

## 4. 术语与领域模型

| 术语 | 含义 |
|---|---|
| **Profile（实例）** | 一个可启停的 VPN 端点：协议 + 角色 + 协议规格。是路由与状态的宿主 |
| **Peer（对端/客户端）** | 服务端实例下的一个接入方；客户端实例下代表"我自己 + 远端" |
| **Policy（策略）** | 一类流量的分类条件 + 有序候选隧道列表 + 健康探测 + 回切策略 |
| **Tunnel（隧道）** | 运行时概念：Profile 成功 up 后产生的一个网络接口 + 路由表 + mark |
| **Desired / Actual** | 期望状态（库里的 intent） vs 实测状态（从系统探得）。二者差异即 reconciler 的工作 |
| **Generation** | 每次成功应用的配置版本号，用于快照、回滚与幂等判断 |
| **Egress（出口）** | 某类流量最终走的隧道；由 Policy 的候选列表 + 健康状态实时决定 |

### 4.1 三个协议的能力矩阵（决定 UI 呈现，不含糊）

| 能力 | WireGuard | OpenVPN | IKEv2 |
|---|---|---|---|
| 服务端多客户端 | ✔ 原生 | ✔ 原生 | ✔ 原生 |
| 客户端模式 | ✔ | ✔ | ✔ |
| 传输层 | UDP（内核态） | UDP/TCP | UDP 500/4500 |
| 认证 | 公钥（+可选 PSK） | CA 证书 + 可选账号密码 | PSK / EAP-MSCHAPv2 / EAP-TLS |
| 每客户端静态 IP | ✔ AllowedIPs | ✔ ccd `ifconfig-push` | ✔ 池 + 每用户 conn |
| 吊销 | 删对端 | CRL | 删 conn + 证书吊销 |
| 站点到站点 | ✔ 对端 AllowedIPs 带子网 | ✔ `iroute` + ccd | ✔ traffic selector |
| 热更新不中断 | ✔ `wg syncconf` | 需重启该实例（可用 `SIGHUP` 有限） | ✔ `swanctl --load-conns` 增量 |
| 原生客户端覆盖 | 全平台（官方 App） | 全平台 | iOS/macOS/Windows/Android(strongSwan) |
| 服务端端口 | 可配 UDP | 可配 TCP/UDP | 500/4500（NAT-T） |
| 内核依赖 | wireguard 模块或 wireguard-go | `/dev/net/tun` | 内核 xfrm（strongSwan 自带） |

> UI 必须显式呈现"这个协议在你机器上能不能跑"（Doctor 结论），而不是让用户点了才失败。

---

## 5. 系统架构

### 5.1 进程与模块

单一二进制 `fnosvpn`，一个进程承担全部角色（避免多进程带来的状态裂脑）：

```
                    ┌─────────────────────────────────────────┐
  Browser ──HTTP──▶ │  internal/api  (REST v1 + SSE + 静态资源) │
                    ├─────────────────────────────────────────┤
                    │  internal/auth  (Argon2id / session/CSRF)│
                    ├─────────────────────────────────────────┤
                    │  internal/control  Reconciler + 状态机    │
                    │   ├─ internal/domain   领域模型(纯函数)   │
                    │   ├─ internal/store    SQLite + 迁移      │
                    │   ├─ internal/policy   策略编译/仲裁      │
                    │   └─ internal/metrics  采样 + 环形缓冲    │
                    ├─────────────────────────────────────────┤
                    │  internal/driver  (接口 + 三实现)         │
                    │   wireguard │ openvpn │ ikev2             │
                    ├─────────────────────────────────────────┤
                    │  internal/netctl  (ip/nft/sysctl/接口)    │
                    │  internal/probe   (状态探针, 协议专属)     │
                    │  internal/exec    (Live | DryRun 执行器)  │
                    │  internal/pki     (CA/证书/密钥/QR/P12)   │
                    │  internal/doctor  (环境体检)              │
                    └─────────────────────────────────────────┘
```

**依赖方向（严格单向，便于单测）**：`api → control → domain/policy`；`control → driver → (pki, exec, netctl)`；`driver` 不依赖 `store`，只吃纯数据、吐纯数据与执行计划。

### 5.2 目录布局

```
cmd/fnosvpn/main.go              子命令: serve | doctor | install | uninstall | backup | restore | version
internal/
  api/            handlers_*.go, sse.go, router.go, middleware.go
  auth/           password.go(argon2id), session.go, csrf.go, totp.go
  control/        reconciler.go, statemachine.go, snapshot.go, events.go
  domain/         profile.go, peer.go, policy.go, spec_*.go, validate.go
  driver/         driver.go, registry.go, wireguard/, openvpn/, ikev2/
  exec/           executor.go, live.go, dryrun.go, recorder.go
  netctl/         iface.go, route.go, nft.go, sysctl.go, dns.go, detect.go
  probe/          probe.go, wireguard.go, openvpn.go, ikev2.go
  pki/            ca.go, x509.go, pkcs12.go, wgkeys.go, qr.go
  policy/         compile.go, allocator.go, failover.go, health.go
  doctor/         doctor.go, checks_*.go
  metrics/        sampler.go, store.go
  store/          db.go, migrations/*.sql, repo_*.go
  web/            dist/ (嵌入产物), embed.go
web/              Preact + TypeScript + Vite 源码
packaging/        install.sh, systemd/, sudoers/, fpk/
testdata/golden/  三协议渲染黄金文件
```

### 5.3 运行时路径

| 路径 | 内容 | 权限 |
|---|---|---|
| `/usr/local/fnosvpn/fnosvpn` | 二进制 | 0755 root:root |
| `/etc/fnosvpn/config.toml` | 主配置 | 0600 root |
| `/etc/fnosvpn/master.key` | 静态加密主密钥（32B） | 0600 root |
| `/etc/fnosvpn/profiles/<id>/` | 生成的协议配置、证书、密钥 | 0700 root |
| `/var/lib/fnosvpn/state.db` | SQLite | 0600 root |
| `/var/lib/fnosvpn/run/` | unix socket、pid、ovpn management socket | 0700 root（ovpn 子目录 0750 nobody） |
| `/var/lib/fnosvpn/snapshots/<gen>/` | 变更快照（文件哈希 + nft/route 导出） | 0700 root |
| `/var/log/fnosvpn/` | 日志（轮转） | 0700 root |

---

## 6. 执行层与特权模型（无容器）

### 6.1 特权来源

- 二进制由 root 安装，systemd unit `User=root`（数据面需要 `CAP_NET_ADMIN` + 读写 `/dev/net/tun` + 内核模块加载 + 进程管理）。
- **不引入 setuid helper**：多一层 SUID 就多一层攻击面，而且 fnOS 上更容易被安全策略拦；root 常驻服务 + 严格参数校验更可控。
- Web 监听默认 `127.0.0.1:8099`，允许配置为 `0.0.0.0` 但打开时强制要求设置强口令并在 UI 顶部常驻风险横幅。

### 6.2 Executor 抽象（可测性的地基）

```go
// 所有副作用（写文件、跑命令、改内核）都必须经过 Executor，禁止直连 os/exec。
type Executor interface {
    // WriteFile 原子写（tmp + rename），记录前后哈希
    WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) (Change, error)
    RemovePath(ctx context.Context, path string, recursive bool) (Change, error)
    // Run 只接受 argv 数组，永不拼接 shell；stderr 入环形缓冲，stdout 受长度上限保护
    Run(ctx context.Context, cmd Command) (Result, error)
    Mode() Mode // Live | DryRun
}

type Command struct {
    Argv     []string          // Argv[0] 必须是绝对路径且在允许清单内
    Env      []string          // 白名单键
    Timeout  time.Duration
    Stdin    []byte
}
```

- `BindTo` 曾计划放在 `Command` 里，**已移除**（2026-12-07，P2 实现期发现与事实冲突）：
  `SO_BINDTODEVICE` 是 **socket 选项**而非进程属性，无法给子进程设置。健康探测的接口
  绑定落在 `internal/netctl.Dialer`（socket 层）；探测不经过 `Executor`，因为它只读观测。
- `Live`：真执行。
- `DryRun`：记录为 `RecordedChange`，写入 `--exec-root` 指定的影子根目录，供测试断言；探针在 DryRun 下由**意图推导**状态并附 `simulated=true`。
- 命令白名单（硬编码）：`ip`、`nft`、`wg`、`wg-quick`、`openvpn`、`swanctl`、`ipsec`、`sysctl`、`modprobe`、`dnsmasq`、`resolvectl`、`kill`（仅限本进程树 pid）。**拒绝**任何 `sh -c`、管道、重定向。

### 6.3 应用一次变更的固定流程（事务化）

```
1. 计算 desired（domain 纯函数）→ 渲染 artifacts（driver 纯函数）
2. 预检：端口占用 / 网段冲突 / 接口名冲突 / mark 表冲突 / 依赖二进制存在
3. 快照：当前相关文件哈希 + `nft list table inet fnosvpn` + `ip rule` + `ip route show table all`(仅本系统表)
4. 应用：写文件（原子）→ 执行最小命令序列（幂等、可重入）
5. 校验：`ip route get <probe> mark <m>` 命中预期 dev；探针取状态；偏离则判定失败
6. 失败 → 自动回滚到快照 → 记录事件 `apply_failed_rolled_back`
7. 成功 → generation+1、落快照、发 SSE
```

**幂等性要求**：任意步骤重复执行结果一致；重复 apply 相同 desired 不产生规则抖动（比对哈希后跳过）。

---

## 7. 协议驱动

### 7.1 驱动契约

```go
type Driver interface {
    Protocol() Protocol                    // wireguard | openvpn | ikev2
    Capabilities() Capabilities            // 静态能力矩阵（见 4.1）
    Validate(s Spec) ([]Issue, error)      // 纯函数，错误分级 error/warn
    Plan(p Profile) (Plan, error)          // 渲染 artifacts + 命令序列 + 依赖
    Apply(ctx context.Context, ex Executor, p Profile) error
    Stop(ctx context.Context, ex Executor, p Profile) error
    Probe(ctx context.Context, pr Prober, p Profile) (Status, error)

    // 服务端专属
    AddPeer(ctx context.Context, ex Executor, p Profile, peer Peer) (Material, error)
    RemovePeer(ctx context.Context, ex Executor, p Profile, peer Peer) error
    Revoke(ctx context.Context, p Profile, peer Peer) error   // CRL / 删 conn / 删证书

    // 客户端专属
    Import(raw ImportInput) (Spec, []Issue, error)            // 粘贴/上传/字段
    Export(p Profile, peer *Peer) (Bundle, error)             // 分发包（含 QR、mobileconfig…）
}
```

`Plan` 是纯函数、可快照、可 diff —— 这让"变更预览"和"黄金文件测试"成为可能，而 `Apply` 只做执行。

### 7.2 WireGuard 实现要点

**服务端生成物**（`/etc/fnosvpn/profiles/<id>/wg.conf`）：

```ini
[Interface]
Address = 10.181.0.1/24
ListenPort = 51820
PrivateKey = <base64>
MTU = 1420
# 不写 PostUp/PostDown：NAT 与转发由 netctl/nft 统一拥有，避免两套规则打架
Table = off

[Peer]
# peer:手机-张三 (id: p_7f3a)
PublicKey = <base64>
PresharedKey = <base64>          # 可选
AllowedIPs = 10.181.0.2/32
PersistentKeepalive = 25
```

- **`Table = off` 是我们的关键决策**：`wg-quick` 不自动下路由，路由完全由策略引擎掌握；否则 wg-quick 会写 `0.0.0.0/0` 抢默认路由。
- 网卡名：`fnv-wg<idx>`（≤15 字符）。
- 热加对端：生成 `wg` 原生格式（去掉 `Address/Table/MTU/DNS` 等 `wg-quick` 专属键），执行 `wg syncconf fnv-wg0 <stripped>`，**不重启接口、不断其他对端**。
- 状态：`wg show all dump` 解析 → 每对端 `latest_handshake`、`rx/tx`、`endpoint`、`allowed_ips`。
- 密钥：`x/crypto/curve25519`；私钥落盘 0600，API 永不回显私钥（只回公钥）；导出时才解密并标注敏感。
- 二维码：`skip2/go-qrcode` 直接出 PNG data-URI（手机扫码即导入）。
- 站点到站点：对端 `AllowedIPs` 支持表 `10.181.0.9/32, 192.168.50.0/24`，并在服务端 `nft` 放行转发 + 可选 `masquerade` 关闭（由策略决定）。
- 配额：v1 做"软配额"（采样累计流量超阈值 → 事件 + 可选自动禁用对端），不做内核级 tc 限速。

**客户端**：导入 `.conf` 时保留 `[Peer]` 全量字段；生成时**强制** `Table = off` + 我方路由；支持"全量（0.0.0.0/0）/ 分流（仅指定 CIDR）/ 仅内网（排除默认路由）"三档；`PersistentKeepalive`、`MTU` 可覆盖。

### 7.3 OpenVPN 实现要点

**PKI（自建，不依赖 easy-rsa 脚本）**：`crypto/x509` 生成
- 根 CA（RSA-3072 或 ECDSA P-384，默认 ECDSA P-384 + SHA-384；为兼容老旧客户端可切 RSA-2048）
- 服务端证书（EKU `serverAuth`，CN = `server.<id>`）
- 客户端证书（EKU `clientAuth`，CN = peer 名）
- CRL（吊销后重签并 `crl-verify`），`serial` 单调递增
- 全部私钥 0600；导出仅 `p12`（带口令）或内联 `.ovpn`

**服务端配置**（`server.conf`，节选关键项）：

```
port 1194
proto udp
dev fnv-ovpn0
topology subnet
server 10.182.0.0 255.255.255.0
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
data-ciphers-fallback AES-256-GCM
tls-version-min 1.2
tls-crypt tls-crypt.key
dh none
ecdh-curve secp384r1
ca ca.crt
cert server.crt
key server.key
crl-verify crl.pem
remote-cert-tls client
keepalive 10 60
persist-key
persist-tun
user nobody
group nogroup
client-config-dir ccd
duplicate-cn            # 可关
client-to-client        # 可关
max-clients 128
push "dhcp-option DNS 10.182.0.1"
push "route 192.168.10.0 255.255.255.0"   # 按策略生成
status /var/lib/fnosvpn/run/ovpn-<id>/status.log 10
management /var/lib/fnosvpn/run/ovpn-<id>/mgmt.sock unix
management-query-passwords
verb 3
```

- 状态采集走 **management socket**（`status 2`）而非解析日志；`kill <cn>` 实现踢人。
- 每客户端静态 IP：`ccd/<cn>` 内 `ifconfig-push 10.182.0.9 255.255.255.0`。
- 服务端路由：**不使用 `push "redirect-gateway"` 默认**；全量隧道场景才 `redirect-gateway def1 bypass-dhcp`，并在 UI 明示会抢占客户端默认路由。

**客户端导入 `.ovpn`**：解析内联 `<ca>`/`<cert>`/`<key>`/`<tls-auth>`/`<tls-crypt>`；提取 `remote`/`proto`/`dev`/`auth-user-pass`；**强制注入 `route-nopull`**（我方接管路由）+ `pull-filter ignore "redirect-gateway"`（避免远端偷改本机默认路由）；账号密码走独立 secrets 表，不写进 conf 明文。

### 7.4 IKEv2（strongSwan）实现要点

**服务端配置**（`swanctl.conf` 片段）：

```
connections {
  fnv-ike {
    version = 2
    local_addrs = %any
    local { auth = pubkey
            certs = server.pem
            id = vpn.example.com }        # 或 IP
    remote { auth = pubkey | eap-mschapv2 | psk }
    pools = pool_v4
    proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048
    send_certreq = no
    send_cert = always                    # Windows 必需
    dpd_delay = 30s
    mobike = yes
    reauth_time = 0
    children {
      fnv-child {
        local_ts = 0.0.0.0/0
        remote_ts = dynamic
        esp_proposals = aes256gcm16-ecp384,aes256-sha256-modp2048
        dpd_action = clear
      }
    }
  }
}
pools {
  pool_v4 { addrs = 10.183.0.0/24  dns = 10.183.0.1,1.1.1.1 }
}
secrets {
  ike-server { id = vpn.example.com  secret = "<PSK>" }     # PSK 模式
  eap-alice  { id = alice  secret = "<password>" }           # EAP-MSCHAPv2 模式
}
```

- 三种远端认证模式在 UI 上是三选一，规格不同、生成物不同：
  - **PSK**：仅需口令，兼容性最好，安全性最弱（应默认告警）。
  - **EAP-MSCHAPv2**：每用户口令；Windows/iOS/Android(strongSwan) 原生支持。
  - **EAP-TLS**：客户端证书（我方 CA 签发），最安全；导出 `.p12`。
- 证书链：CA + 服务端证书（EKU serverAuth，SAN 含 ID）；客户端证书（EKU clientAuth）。吊销 → 重载 CRL。
- 增量重载：`swanctl --load-all`（或 `--load-conns/--load-pools/--load-creds` 分步），不重启 charon。
- 状态：`swanctl --list-sas`（优先 `--list-sas --raw` 机读；不可用时文本解析，解析器单独单测覆盖多版本样例）；`--list-conns` 校验装载。
- 客户端分发包：
  - iOS/macOS：`.mobileconfig`（`com.apple.vpn.managed`，IKEv2 payload，PSK/EAP/证书三种认证形态）
  - Android：`.sswan`（strongSwan 配置 JSON：uuid/name/type/remote/local/certificate）
  - Windows：`Add-VpnConnection` + `Set-VpnConnectionIPsecConfiguration` 的 PowerShell 脚本
  - Linux/通用：`swanctl.conf` 片段 + 证书/PSK
- 客户端导入：接受 `.sswan`、`.mobileconfig`、`swanctl.conf` 片段、或表单（host/ID/PSK/EAP 凭据/证书）。

### 7.5 客户端导入的统一输入

```go
type ImportInput struct {
    Kind    ImportKind   // paste | upload | fields
    Name    string       // 用户给这条连接起的名字
    Proto   Protocol     // 已知或自动嗅探
    Raw     []byte       // 原文（.conf/.ovpn/.mobileconfig/.sswan）
    Fields  map[string]string
}
```

**自动嗅探**规则（顺序、确定性）：`[Interface]+[Peer]` → wireguard；`client`/`remote`/`dev tun`/`<ca>` → openvpn；含 `IKEv2`/`RemoteAddress`/`ikev2` JSON → ikev2；否则报"无法识别"，并给出三种手填入口。嗅探器必须有 fuzz 测试（畸形输入不得 panic）。

---

## 8. 策略路由引擎

### 8.1 标识空间（硬约定，写进常量）

| 资源 | 规则 |
|---|---|
| fwmark | `mark = 0x5600 | idx`，`idx ∈ [1,254]`；匹配时用 `0x5600/0xff00` |
| 路由表 | `table = 1000 + idx`（1001–1254），避开系统默认 255/254/253 |
| `ip rule` 优先级 | `10000 + idx`（10010 起），远离 fnOS/系统规则 |
| 接口名 | `fnv-<proto><idx>`，`proto ∈ {wg,ovpn,ike}`，如 `fnv-wg1`、`fnv-ovpn2` |
| nft 表 | `inet fnosvpn`（唯一，自有；链见 8.2） |
| nft set | `fnv_dst_<policyID>`、`fnv_src_<policyID>`（动态 CIDR 集） |

分配器（`policy/allocator.go`）持久化 idx，删除实例不立即复用（防规则歧义），回收需显式"整理"。

### 8.2 nftables 结构

```
table inet fnosvpn {
  set fnv_dst_10 { type ipv4_addr; flags interval; }        # 每策略一个目标集
  chain mark_out {                                          # 本机出向流量打标
    type route hook output priority mangle; policy accept;
    # 按 policy 顺序求值，命中即 mark + return
    meta l4proto tcp tcp dport 51413 socket cgroupv2 level 2 "system.slice/qbittorrent.service" meta mark set 0x5601 return
    ip daddr @fnv_dst_10 meta mark set 0x5602 return
    ...
  }
  chain mark_pre {                                          # 转发流量（LAN 客户端）打标
    type filter hook prerouting priority mangle; policy accept;
    ip saddr 192.168.10.0/24 ip daddr @fnv_dst_10 meta mark set 0x5602 return
    ...
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "fnv-wg1" masquerade
    oifname "fnv-ovpn2" masquerade
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "fnv-wg1" tcp flags syn tcp option maxseg size set rt mtu   # MSS clamp
    oifname "fnv-wg1" tcp flags syn tcp option maxseg size set rt mtu
  }
}
```

> `level` 必须等于 cgroup 路径的**分量数**（示例 2 段 → 正确写法 `level 2`）；且
> `socket cgroupv2` 只在 `output` 钩子可用，转发链（prerouting）无法按进程匹配。

- **原子更新**：整表写临时文件 → `nft -f` 一次装载（nft 自身保证同一事务内原子替换），绝不逐条 `nft add` 造成中间态。
- **不 flush 他人表**：仅 `table inet fnosvpn`。
- 若检测到 fnOS 使用 `iptables-legacy`，nft 与 legacy 并存时 hook 优先级差异会导致行为不一致 → Doctor 报"混用风险"，并给出一键切换建议（不自动切）。

### 8.3 Policy 编译

```go
type Classifier struct {
    SrcCIDRs   []netip.Prefix   // 源
    DstCIDRs   []netip.Prefix   // 目标
    Ports      []PortRange      // 端口/协议
    Cgroups    []string         // 进程/cgroup v2 路径
    Fallback   bool             // 兜底规则（每策略至多一条，且必须最后）
}
type Policy struct {
    ID       string
    Name     string
    Enabled  bool
    Match    Classifier
    Egress   []EgressHop   // 有序候选
    Health   HealthPolicy
    Switchback SwitchbackMode // auto | manual | never
    // OnAllDown：全候选不可用时的行为（全局裁定 R1）。
    // "block"（默认）= 该策略不产生可用 mark，流量被内核拒绝（写保留 mark 0x5f00）；
    // "direct"     = 该策略的流量不标记、走系统默认路由，并记一条 warning 事件。
    OnAllDown string
}
type EgressHop struct {
    ProfileID string   // 走哪条隧道；空字符串 = 直连（不标记，走 main 表）
    Priority  int      // 1 = 首选，唯一且从 1 连续
}
```

编译产物 = 一组 `nft` 规则 + `ip rule` 条目 + 每 hop 的 `ip route`。**编译是纯函数**，输入 (policies, profiles, healthState) → 输出 `RulesetPlan`，可直接 diff 展示给用户"这次变更会改哪些规则"。

### 8.4 健康探测与故障切换

- 探测目标：每隧道默认 `1.1.1.1` + `223.5.5.5`（可配），方式 `ICMP` 或 `TCP:443` 或 `HTTP HEAD`。
- **绑定接口探测**：`SO_BINDTODEVICE` 绑到该隧道接口 + 使用该隧道的源地址，才能真实验证"这条隧道能不能出网"，而不是验证"本机有没有网"。
- 状态机（每隧道）：`unknown → up → degraded → down`；连续 `fail_threshold`(默认 3) 次失败 → down；连续 `recover_threshold`(默认 2) 次成功 → up。
- 切换：policy 的 active hop 变化 → 重编译规则集 → 原子装载。切换延迟目标 < 2s。
- 回切：`auto`（恢复后延迟 `hold_down` 秒切回，默认 30s，防抖）、`manual`（UI 按钮）、`never`（粘住备用）。
- 事件：`policy.switched`（含 from/to/原因/耗时）、`tunnel.degraded`、`tunnel.recovered`。
- 观测面：UI 显示"当前生效隧道 / 最近 10 次切换"；`ip route get <probe> mark <m>` 作为最终一致性校验。

### 8.5 DNS 策略

#### 8.5.1 为什么"按策略分 DNS"不能简单实现（影响分析）

DNS 解析的归属不在"发起的应用"，而在**解析器进程**：应用把查询发给 `127.0.0.1:53`，真正发往上游的包由 `systemd-resolved`/`dnsmasq` 发出。nft 的 `socket cgroupv2` 只能给"应用到本机解析器"的那个包打标（目的地是回环，打标无意义），而解析器发往上游的包属于解析器自己的 cgroup。所以"qBittorrent 走 A 隧道的 DNS、浏览器走 B 隧道的 DNS"这种**按进程分 DNS** 在纯 netfilter 层不可达。

若不处理，具体会产生 4 类影响：

| # | 场景 | 影响 | 严重度 |
|---|---|---|---|
| I1 | 应用流量走 VPN，DNS 走直连 | **DNS 泄露真实出口**（BT/PT 场景等于白挂 VPN）；解析结果可能指向直连才可达的 CDN 边缘，造成"能解析连不上" | 高 |
| I2 | 接管全局 DNS 后隧道故障 | 整机域名解析瘫痪，**包括管理面**（`*.local`/DDNS 都挂）；必须由 boot_guard 的 DNS 活性检查兜住 | 高 |
| I3 | 企业内网 split-horizon 域名 | 走公网 DNS 得到 NXDOMAIN 或错误 IP；只能把整机 DNS 切到该隧道，又导致其余域名被企业 DNS 看到 | 中 |
| I4 | 两条隧道各带内部 DNS | 只能选一边，另一边的内部域名解析不了 | 中 |

#### 8.5.2 v1 采用的三档（可组合，默认"不接管"）

1. **不接管（默认，零风险）**：不碰系统解析配置；若检测到"流量走隧道但 DNS 走直连"的泄露组合，Doctor 报 `DNS_LEAK_RISK` 并给出建议。
2. **系统解析器接管**：备份原配置（Doctor 探测 fnOS 实际路径）→ 写入指定上游 → 记录"由我们接管"→ 停用/卸载还原。适用于"全量出海"这种单一出口场景。接管前必须通过 boot_guard 的 DNS 活性检查。
3. **域名分流（dnsmasq，可选组件）**：按域名后缀映射上游 —— `server=/corp.example/10.181.0.1`、`server=/lan/192.168.10.1`、其余走上行。**这是真正能覆盖多数需求的一档**（内网/企业域名走对应隧道，其余走本地），且实现上只依赖域名，不依赖请求者身份。
   - 增强：每个上游可**绑定到指定隧道**（上游查询经对应路由表发出，`:上游 → 隧道` 一一对应），从而做到"**按域名选隧道 DNS**"，避免 I3/I4 中"整机 DNS 被迫倾向一边"的问题。
4. **每隧道 DNS 代理端口（补丁档，与 1–3 独立）**：为每个隧道起一个本机 DNS 转发端口，绑定该隧道的路由/设备：`127.0.0.1:5353 → fnv-wg1`、`127.0.0.2:5353 → fnv-ovpn2`（地址与端口可配）。用途：让用户把**单个应用**的 DNS 指到对应地址，从而以"应用配合"的方式达成"该应用 DNS 也走该隧道"。UI 里对每个隧道直接给出可复制地址，并在应用的推荐配置文档里写明。

#### 8.5.3 明确不做与残留缺口

- **不做**：按应用/按策略组的 DNS 归属。想做到需要 eBPF 在 socket 层取 `cgroup_id` 再选上游（依赖 `bpf_get_current_cgroup_id` + CO-RE/BTF），而 fnOS 的 `-trim` 内核是否带 BTF 无法离线断言；这类实现一旦 BTF 缺失会静默退化，比"没有这个功能"更危险。**在 UI 上直说缺口**，而不是给一个看起来能选、实际不生效的开关。
- **残留缺口（必须写进 UI 与文档）**：同一台 NAS 上，"某进程走 A 隧道且其 DNS 也走 A" 无法只靠策略达成；可行替代是 ① 用域名分流让该进程访问的域名指向 A 的上游，或 ② 在该进程自己的配置里指定 DNS 服务器，或 ③ 给该进程单独的网络命名空间（v1 不做）。
- **能覆盖的替代**：对**局域网客户端**（转发流量），解析请求的来源 IP 可见，可按源分组给出不同上游（`dnsmasq --interface/--listen-address` + 源地址策略路由），这部分是可做的，纳入域名分流档的附属能力。

> 决策（F6，2026-12-07）：**采纳本方案**，不上 eBPF。理由：纯 netfilter 层无法归属请求者；eBPF 依赖 BTF，fnOS `-trim` 内核不可断言，缺失时静默退化比"没有该功能"更危险。缺口必须在 UI 与文档中明示，并提供 DNS 泄露检测（Doctor `DNS_LEAK_RISK`）作为兜底提示。

---

## 9. 状态机与 Reconciler

### 9.1 Profile 状态机

状态集合：`draft`（已保存未启用）、`preparing`（预检/快照/渲染/写文件）、`up`（接口在、进程在、探针在线）、`degraded`（接口与进程都在，但健康探测连续失败）、`down`（已停止、资源已回收）、`failed`（起不来或 preparing 出错，附 reason 与回滚结果）。

| 当前 | 事件 | 下一态 | 副作用 |
|---|---|---|---|
| draft / down / failed | `enable` | preparing | 预检 → 快照 → 渲染 → 应用 |
| preparing | `apply_ok` | up | 探针首次采样、generation+1 |
| preparing | `apply_error` | failed | **自动回滚到快照**、`apply_failed_rolled_back` |
| up | `probe_fail × fail_threshold` | degraded | `tunnel.degraded`、策略可能切备 |
| degraded | `probe_ok × recover_threshold` | up | `tunnel.recovered`、按 switchback 决定回切 |
| up / degraded | `disable` / `stop` | down | 停进程 → 删接口 → 撤规则 → 还原 sysctl |
| failed | `retry` | preparing | 重新收敛（不计入熔断计数之外的惩罚） |
| 任意 | `remove` | （记录删除） | 先 down，再删 |

`degraded` 必须显式建模：这是软路由里最常见的真实态（隧道活着但出不去），把它糊成 `up` 会让用户看到"绿点却上不了网"。

### 9.2 Reconciler

- 周期（默认 5s，可配 1–60s）与事件驱动（用户操作、探测状态变化）双触发；
- 单飞（single-flight）：同一 profile 同时只有一个收敛任务，其余请求合并；
- 收敛前比对 `desired.Generation == actual.Generation && 渲染哈希一致` → 跳过（零抖动）；
- 漂移检测：外部有人手改（例如手动 `wg-quick down`）→ 记录 `drift.detected`，按 `mode`（`enforce` 默认 / `observe`）决定是否纠偏；
- 全局串行化"规则集应用"：nft/ip rule 的装载在全进程内串行，避免并发写坏。

### 9.3 boot_guard（开机安全网）细则

开机是本产品**唯一不可承受失败**的路径，因此单独定义：

1. 服务启动后**不立即**拉起隧道；先等 `network-online` 就绪，再静默 `settle=30s`（避免与 fnOS 自身网络初始化抢跑）。
2. 逐个 profile 串行拉起（不并发，防规则竞态），每个预算 `budget=60s`。
3. 每个拉起后执行 **guard 检查**（全部通过才算成功）：
   - 默认网关 `ip route get <gw>` 可达；
   - 管理端口可从本机 `127.0.0.1:8099` 自连成功；
   - `ip route get <management_probe> mark <our_mark>` **不**命中任何 VPN 接口（防把自己锁在门外）；
   - 宿主已配置的上行 DNS 仍可解析（防 DNS 被隧道带走后无法解析）。
4. 任一检查失败 → 立即停该 profile、回滚其规则、标记 `failed`，事件 `boot_guard.tripped`，**继续下一个**（不连坐）。
5. 熔断：同一 profile 连续 3 次开机拉起失败 → 自动置 `autostart=0`，事件 `autostart.disabled`，并在 UI 概览常驻提示（用户必须显式恢复）。
6. 全部完成后写 `events(kind='boot.completed', detail={brought_up, failed, skipped})`，UI 概览显示"上次开机：2 起 1 失败"。

guard 常量可配但**不允许关闭**（只允许调整阈值）—— 关闭它等于把 fnOS 的开机稳定性交给运气。

---

## 10. 数据模型（SQLite，`modernc.org/sqlite` 纯 Go）

```sql
-- 实例
CREATE TABLE profiles (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL, role TEXT NOT NULL,        -- server|client
  enabled INTEGER NOT NULL DEFAULT 0, autostart INTEGER NOT NULL DEFAULT 0,
  boot_guard INTEGER NOT NULL DEFAULT 1,
  spec_enc BLOB NOT NULL,                            -- AES-256-GCM(spec JSON)
  spec_meta TEXT NOT NULL,                           -- 可公开的非敏感摘要 JSON
  generation INTEGER NOT NULL DEFAULT 0,
  iface TEXT, table_id INTEGER, mark INTEGER,        -- 分配结果
  state TEXT NOT NULL DEFAULT 'draft', state_reason TEXT,
  last_error TEXT, created_at INTEGER, updated_at INTEGER
);

-- 对端
CREATE TABLE peers (
  id TEXT PRIMARY KEY, profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  name TEXT NOT NULL, kind TEXT NOT NULL,            -- device|site|user
  pubkey TEXT, tunnel_ip TEXT, allowed_cidrs TEXT,   -- JSON 数组
  static_ip TEXT, cert_serial TEXT, cert_pem BLOB, cert_key_enc BLOB,
  cred_user TEXT, cred_secret_enc BLOB,              -- EAP/PSK/账号
  quota_bytes INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1,
  revoked_at INTEGER, revoked_reason TEXT,
  created_at INTEGER, UNIQUE(profile_id, name)
);

-- 策略
CREATE TABLE policies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER DEFAULT 1,
  classifier TEXT NOT NULL,                          -- JSON: src/dst/ports/cgroups/fallback
  health TEXT NOT NULL, switchback TEXT DEFAULT 'auto',
  sort_order INTEGER NOT NULL DEFAULT 0, created_at INTEGER
);
CREATE TABLE policy_hops (
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL, profile_id TEXT,        -- NULL = direct
  PRIMARY KEY (policy_id, priority)
);

-- 事件/审计（同一表，kind 区分；审计不可删）
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
  kind TEXT NOT NULL, severity TEXT NOT NULL,        -- info|warn|error|audit
  profile_id TEXT, peer_id TEXT, policy_id TEXT,
  message TEXT NOT NULL, detail TEXT, actor TEXT
);
CREATE INDEX idx_events_at ON events(at DESC);

-- 指标采样（原始 60s，保留 24h；5m 聚合保留 7d）
CREATE TABLE samples (
  ts INTEGER NOT NULL, profile_id TEXT NOT NULL,
  rx_bytes INTEGER, tx_bytes INTEGER, peers INTEGER, up INTEGER
);
CREATE TABLE samples_5m (ts INTEGER NOT NULL, profile_id TEXT NOT NULL,
  rx_bytes INTEGER, tx_bytes INTEGER, peers INTEGER, up INTEGER);

CREATE TABLE sessions (
  token_hash BLOB PRIMARY KEY, created_at INTEGER, expires_at INTEGER,
  ua TEXT, ip TEXT, csrf TEXT, readonly INTEGER DEFAULT 0
);

CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER);
```

**加密策略**：`spec_enc`、私钥、PSK、EAP 口令全部 AES-256-GCM，密钥来自 `/etc/fnosvpn/master.key`（0600 root，首次启动生成）。不采用"管理员口令派生"作为唯一密钥 —— 那会让开机自启的隧道因无人解锁而失效，与"NAS 无人值守"冲突。可选 `enpassphrase` 模式：登录时解锁内存中的 KEK，牺牲无人值守换更高安全性，UI 明确提示。

---

## 11. API 契约（`/api/v1`）

| Method | Path | 说明 |
|---|---|---|
| POST | `/auth/login` | 口令（+可选 TOTP）→ 会话 Cookie + CSRF token |
| POST | `/auth/logout` | 注销 |
| GET | `/auth/me` | 当前身份/是否只读/是否需改初始口令 |
| GET | `/system/doctor` | 环境体检结果（缓存 + 手动刷新） |
| GET | `/system/overview` | 概览：实例态、隧道态、探测态、流量汇总 |
| GET | `/profiles` | 列表 |
| POST | `/profiles` | 创建（`protocol`,`role`,`name` + `spec`）；返回校验问题 |
| POST | `/profiles/validate` | 只校验不落库（创建向导实时校验） |
| GET | `/profiles/{id}` | 详情（脱敏） |
| PATCH | `/profiles/{id}` | 修改（生成新 generation，不自动应用） |
| POST | `/profiles/{id}/plan` | **变更预览**：返回将改动的文件/命令/规则 diff |
| POST | `/profiles/{id}/apply` | 应用（`plan_hash` 必须匹配，防 TOCTOU） |
| POST | `/profiles/{id}/enable` / `/disable` | 启停 |
| POST | `/profiles/{id}/rollback` | 回滚到上一 generation |
| GET | `/profiles/{id}/logs` | 环形日志（`?lines=&follow=`） |
| GET | `/profiles/{id}/peers` | 对端列表（含实时握手/流量） |
| POST | `/profiles/{id}/peers` | 新增对端 → 返回分发包 + QR |
| PATCH | `/profiles/{id}/peers/{pid}` | 改名/禁用/静态 IP/配额 |
| DELETE | `/profiles/{id}/peers/{pid}` | 删除（WireGuard 热删 / OpenVPN 吊销证书 / IKE 删 conn） |
| POST | `/profiles/{id}/peers/{pid}/revoke` | 吊销（保留审计） |
| GET | `/profiles/{id}/peers/{pid}/bundle` | 导出：`wg-conf`/`ovpn`/`p12`/`mobileconfig`/`sswan`/`qrcode` |
| POST | `/profiles/import` | 客户端导入（粘贴/上传/字段）→ 返回嗅探结果与解析告警 |
| GET/POST | `/policies` | 策略列表/创建 |
| PATCH/DELETE | `/policies/{id}` | 修改/删除 |
| POST | `/policies/{id}/preview` | 规则集预览（编译产物） |
| GET | `/routing/state` | 当前 mark/table/rule/route 快照 + `ip route get` 校验结果 |
| GET | `/metrics?profile=&range=` | 采样序列 |
| GET | `/events?since=&kind=` | 事件流（分页） |
| GET | `/events/sse` | SSE 实时流（事件 + 状态 + 指标增量） |
| GET/POST | `/settings` | 全局设置（监听地址、探测目标、DNS 模式、日志级别） |
| POST | `/backup` / `/restore` | 加密备份/恢复（默认不含主密钥，仅本机可恢复） |
| POST | `/backup/migration` | 迁移包导出（含主密钥；需二次确认 + 独立强口令 + 审计） |
| POST | `/system/dns-apply` / `/system/dns-restore` | 解析器接管/还原 |

**横切约定**
- 认证：Cookie 会话（`HttpOnly; SameSite=Strict`；TLS 时 `Secure`）+ 双提交 CSRF（`X-CSRF-Token`）；只读会话禁止所有非 GET。
- 错误体：`{"error":{"code":"...","message":"...","details":[...],"trace_id":"..."}}`；`code` 稳定可判（如 `PORT_IN_USE`、`CIDR_OVERLAP`、`PLAN_STALE`、`PRIVILEGE_MISSING`、`DRIVER_UNSUPPORTED`）。
- 幂等：`POST /apply` 用 `plan_hash`；`POST /peers` 支持 `Idempotency-Key`。
- 分页：`?cursor=&limit=`；日志/SAS 长度上限 2MB。

---

## 12. 安全设计

| 面 | 措施 |
|---|---|
| 认证 | Argon2id（m=64MB,t=3,p=2）；初始口令由安装脚本随机生成并打印一次 / fpk 向导采集；首次登录强制改密 |
| 会话 | 32B 随机 token，DB 存 SHA-256；默认 12h 空闲过期；可"退出全部" |
| 2FA | 可选 TOTP（RFC 6238）+ 恢复码；开启后 QR 展示 |
| 传输 | 默认仅回环；对外监听建议前置 fnOS 反向代理/TLS；HTTP 直连时 UI 常驻风险条 |
| 授权 | 会话级 `readonly` 标志；所有写操作校验 CSRF + 只读拒绝 |
| 密钥 | 私钥/PSK 落盘 0600，静态 AES-GCM 加密；API/日志/事件**一律脱敏**；`GET /bundle` 是唯一出口且写审计 |
| 命令执行 | argv 白名单 + 绝对路径 + 无 shell；接口名/路径参数正则校验；拒绝 `..`、空白、`;`、`$()` |
| 路径安全 | 所有落盘路径由 `profileID` 正则 `^[a-z0-9_-]{8,32}$` 拼接，拒绝符号链接逃逸（`os.Lstat` + `O_NOFOLLOW`） |
| 审计 | 登录/改密/启停/增删对端/导出密钥/回滚/策略变更 全量入 `events(kind='audit')`，不可删（仅归档） |
| 限流 | 登录 5 次/5 分钟/IP 后锁 15 分钟；API 全局 100 req/s 令牌桶 |
| 网络面 | 管理端口不随 VPN 策略走（显式 `ip rule` 保护，防"开了 VPN 把自己锁在门外"） |

**最后一条是真实事故预防**：任何策略若命中管理端口/管理源网段，编译期直接拒绝并报错。

---

## 13. 观测与运维

- **日志**：`/var/log/fnosvpn/{app,apply,protocol}.log`；`lumberjack` 式轮转（10MB×5）；日志分级 `debug|info|warn|error`；协议进程 stdout/stderr 收进环形缓冲（8k 行/实例）供 UI 查看。
- **指标**：60s 采样（rx/tx/peers/up），24h 原始 + 7d 5m 聚合；UI 三档曲线（5m/1h/24h）。
- **事件**：状态迁移、策略切换、探测翻转、证书到期（30/7/1 天提醒）、配额接近/超限、apply 失败。
- **体检项（Doctor）**：内核版本/发行版、`wireguard` 模块可加载、`/dev/net/tun`、`ip_forward`、`nft` 后端与 `iptables-legacy` 混用、`openvpn`/`swanctl` 二进制与版本、端口占用（500/4500/1194/51820/8099）、fnOS 自身端口占用、既有 `fnv-*` 接口残留、磁盘空间、systemd unit 状态、`dnsmasq` 可用性、cgroup v2 挂载与 `socket cgroupv2` 支持。
- **备份（默认不含主密钥）**：全量 bundle（profiles + peers + policies + 设置 + 证书），`spec_enc`/私钥等字段**保持加密原样**，AES-GCM 口令加密为 `.fnvbak`；恢复时校验版本 + 冲突策略（覆盖/合并/新建）。由于主密钥不在包内，**默认备份只能恢复到本机**（或恢复到持有同一 `master.key` 的机器）——这是有意的安全取舍。
- **迁移模式（跨机恢复的唯一正规路径）**：显式导出「迁移包」= 备份包 + `master.key`，要求 ① 二次确认弹窗逐条列出将要泄露的内容，② 独立强口令（≥16 位）+ 二次校验，③ 落审计事件 `backup.migration_exported`，④ UI 永久提示"迁移完成后必须轮换所有对端密钥"。恢复方导入后自动生成 `key-rotation` 待办清单。
- **升级**：`upgrade_init` 做 DB 迁移（`schema_migrations`）+ 配置兼容转换；迁移失败即回滚到备份 DB。
- **卸载**：停服务 → 停所有隧道 → 还原 `ip_forward`/DNS/`nft` 表 → 删除自身规则与接口 → 询问保留/删除数据。

---

## 14. Web 控制台（IA 与关键交互）

```
概览        ├ 顶部健康条（体检结论：可用/受限/不可用 + 原因）
            ├ 三张协议卡（各自在线实例数、流量、健康）
            ├ 出口决策图（每条 Policy → 当前生效隧道 → 备用）
            └ 最近事件（折叠）
实例        ├ 列表（协议图标 / 角色徽标 / 状态点 / 流量 / 快捷启停）
            ├ 新建向导：① 选协议（含"本机可用性"标记）② 选角色（服务端/客户端）
            │           ③ 规格（服务端：端口/网段/认证方式；客户端：导入/手填）
            │           ④ 预检与变更预览（Plan diff）⑤ 应用
            └ 详情：状态机时间线 / 配置（脱敏）/ 对端表 / 分发包 / 日志 / 回滚
对端        └ 服务端实例内：表格 + "新增设备" → 一步出 QR + 下载；吊销/踢线
分流        ├ Policy 列表（拖拽排序候选隧道）
            └ 编辑器：分类条件（源/目/端口/进程）+ 候选隧道 + 探测参数 + 回切
监控        └ 三档曲线 + 每隧道握手/RTT/丢包
路由        └ 只读视图：mark/table/rule/route + `ip route get` 自检结果（排障神器）
日志         └ 应用日志 / 协议日志 / 事件（可过滤、可跟随）
设置        ├ 监听地址与端口、TLS 提示、只读口令、2FA
            ├ DNS 模式（系统接管 / dnsmasq 分流 / 不接管）
            └ 备份/恢复、卸载数据选项
```

**交互原则**
1. 一切破坏性操作先出 Plan（改哪些文件/命令/规则），再 `apply`；`plan_hash` 防止"看着 A 实际执行 B"。
2. 每个失败都必须回答"为什么 + 怎么办"：错误码 → 中文解释 → 修复建议（能一键修的给按钮）。
3. 状态语义不撒谎：DryRun/未接真实数据面时，实例卡片带**"模拟"角标**。
4. 移动端可用（NAS 用户常从手机看），断点 `≥1200 / 800–1200 / <800` 三档。

---

## 15. 打包与安装

### 15.1 主路径：root 安装脚本 + systemd

```
packaging/install.sh
  ├ 检查：root、架构、fnOS/Debian、systemd、必需命令
  ├ 安装二进制到 /usr/local/fnosvpn/
  ├ 生成 /etc/fnosvpn/{config.toml,master.key}
  ├ 安装 unit: /etc/systemd/system/fnosvpn.service
  ├ systemctl daemon-reload && enable --now
  ├ 打印初始管理员口令（一次）+ 访问地址
packaging/uninstall.sh   # --keep-data 保留 /var/lib/fnosvpn
```

`fnosvpn.service` 关键点（开机安全网的落点）：

```ini
[Unit]
Description=fnosvpn · fnOS multi-protocol VPN hub
After=network-online.target
Wants=network-online.target
# 不设置 Before=，不进入 boot 关键路径；失败不阻塞启动

[Service]
Type=notify
ExecStart=/usr/local/fnosvpn/fnosvpn serve --config /etc/fnosvpn/config.toml
Restart=on-failure
RestartSec=5
TimeoutStartSec=30
# 隧道按 profile.autostart 异步拉起，绝不在此阻塞
ProtectSystem=full
ReadWritePaths=/etc/fnosvpn /var/lib/fnosvpn /var/log/fnosvpn
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_MODULE CAP_DAC_OVERRIDE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_MODULE
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

> 注：`CAP_SYS_MODULE` 仅用于 `modprobe wireguard`；若 Doctor 判定模块已内建或改用 `wireguard-go`，可去掉。

### 15.2 次路径：fpk 外壳（窄授权）

- fpk 不承担数据面，只做：桌面图标 / 内嵌 iframe 打开控制台 / 启停服务 / 首次配置向导。
- `config/privilege`：`run-as: package`（合法）+ `extra-groups: ["fnosvpn"]`（可选）。
- 启停通过**极窄 sudoers** 完成（无 setuid、无通配）：

```
# /etc/sudoers.d/fnosvpn  (0440 root:root)
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl start fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl stop fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl restart fnosvpn
%fnosvpn ALL=(root) NOPASSWD: /usr/bin/systemctl is-active fnosvpn
```

- `cmd/main`：`start|stop|status` 走上述 sudo 命令；`status` 用 `is-active` 映射 `exit 0 / 3`；错误写 `TRIM_TEMP_LOGFILE`。
- `manifest`：`service_port = 8099`、`desktop_uidir = ui`、`desktop_applaunchname = fnosvpn.Application`、`platform = x86|arm` 分两包、`install_dep_apps` 留空（不强塞 python/node）。
- `wizard/install`：采集管理员口令（可选）+ 是否启用开机自启 + 监听地址。
- **未验证项必须在文档与 UI 标注**：`install_*` 脚本的实际执行身份、`extra-groups` 是否生效、`service_port` 端口检查行为 —— 需真机验收（见 §16.4）。

### 15.3 构建

- `CGO_ENABLED=0` 纯静态（`modernc.org/sqlite` 无 cgo）→ `GOOS=linux GOARCH=amd64|arm64`。
- 前端 Vite 构建产物 `web/dist` 提交入库并由 `go:embed` 嵌入（安装包零运行时依赖，不需要 node）。
- 产物命名：`fnosvpn_<version>_linux_<arch>.tar.gz`（含二进制、install.sh、unit、README、LICENSE）。

---

## 16. 测试与验收

### 16.1 分层策略

| 层 | 范围 | 工具/做法 | 门槛 |
|---|---|---|---|
| L1 单元 | 纯函数：规格校验、三协议渲染（黄金文件）、导入嗅探/解析、策略编译、mark/table 分配、状态机迁移、CRL/P12、QR | `go test ./...`；`testdata/golden/*` | 必绿；行覆盖 ≥80%（`domain/driver/policy` 核心 ≥90%） |
| L2 契约 | Executor 与命令白名单；DryRun 记录与快照/回滚；API handler（`httptest`）；SSE 背压；错误码 | 表驱动 + `go test -race` | 必绿 |
| L3 端到端（无特权） | 起真实进程 `--exec-mode=dry-run --exec-root=tmpdir`，走完整用户旅程：体检→建 WG 服务端→加对端→导出 QR→建 OVPN 客户端→导入 .ovpn→建策略→切换→回滚→备份恢复 | Go 集成测试 + 脚本 | 必绿，且**产物快照可 diff** |
| L4 真机/VM（有特权） | 真隧道：三协议并发、分流生效、故障切换、开机重启、卸载还原 | 手工/脚本清单（§16.4） | 需 fnOS 设备或带 NET_ADMIN 的 VM；CI 中标记 `skipped` 而非假装通过 |
| L5 模糊 | 导入器（畸形/超大/嵌套）、路径与接口名校验、nft 规则注入 | `go test -fuzz` 各 30s | 不得 panic、不得越权写 |

**不可验证声明**：本开发机无 NET_ADMIN / 无 docker socket / netns 被禁，L4 在本机**不可能**通过。实现与文档必须统一标注，禁止把 L1–L3 的绿说成"隧道跑通了"。

### 16.2 黄金文件清单（必须覆盖的渲染分支）

- WireGuard：服务端（0/1/多对端、PSK 有无、MTU 自定义、站点到站点子网）、客户端（全量/分流/仅内网、`Table=off` 强制）
- OpenVPN：服务端（ECDHE+AEAD、`duplicate-cn` 开关、ccd 静态 IP、CRL 生效）、客户端（内联证书、`auth-user-pass`、`route-nopull` 注入、TCP 模式）
- IKEv2：服务端（PSK/EAP-MSCHAPv2/EAP-TLS 三种）、客户端分发包（`.mobileconfig` PSK 与 Cert 两种、`.sswan`、Windows 脚本）、`swanctl --list-sas` 文本解析的多版本样例

### 16.3 关键不变量（测试要断言）

1. 任何 apply 失败后，系统状态与快照一致（文件哈希、规则集）；
2. 同一 desired 重复 apply 不产生任何写入与规则变更；
3. 渲染中**永不**出现明文私钥/PSK（除 `GET /bundle` 且带审计）；
4. 管理端口永远不会被任何 Policy 命中（编译期拒绝）；
5. mark/table 分配在全生命周期唯一，删除后不复用；
6. DryRun 下所有需要特权的命令都被记录且**未执行**。

### 16.4 真机验收清单（交付时给用户）

- [ ] 安装脚本在 fnOS 上跑通，服务自启，Web 可访问
- [ ] 三协议各自服务端起停，手机/PC 客户端可连入
- [ ] 三协议并存在线，`ip -br a` 三个 `fnv-*` 接口，`ip rule` 三条，互不覆盖
- [ ] 全量隧道客户端 + 局域网 NAS 访问不断（策略未命中管理面）
- [ ] 主隧道 kill 后 ≤5 秒（目标 ≤2 秒）切备用，恢复后按策略回切
- [ ] 重启机器后：飞牛正常启动（**最关键**），VPN 按 autostart 恢复或按 boot_guard 回滚
- [ ] 卸载后：`ip_forward`、`resolv.conf`、`nft` 表、`ip rule` 均还原
- [ ] 证书到期提醒、吊销后客户端立即被拒

---

## 17. 分期交付（每期可独立验收）

| 期 | 内容 | 出口标准 |
|---|---|---|
| **P0 地基** | 仓库骨架、Executor(Live/DryRun)、store+迁移、auth、Doctor、Web 外壳（概览/体检）、CI | L1/L2 绿；DryRun 起服务能看到体检页 |
| **P1 WireGuard（设备接入）** | 驱动全量（服务端/客户端/**设备接入**对端/QR/热加/配额）+ 实例 CRUD + Plan/Apply/Rollback + 分发包。数据模型预留 `allowed_cidrs`/`no_masquerade` 字段但**不在 UI 暴露** site-to-site | WG 黄金文件全绿；DryRun 旅程通过；UI 无 site-to-site 入口 |
| **P2 策略路由 + 站点到站点** | ① 编译/分配/规则集装载/健康探测/故障切换/路由自检视图；② **site-to-site**：对端 `AllowedIPs` 带子网、服务端转发不 masquerade、双向路由与网段冲突检查、互联向导 | 不变量 1–6 全绿；规则 diff 可读；site-to-site 双 NAS/双网段黄金文件全绿 |
| **P3 OpenVPN** | PKI/CA/CRL、服务端、客户端导入、management 状态、踢人 | OVPN 黄金文件全绿 |
| **P4 IKEv2** | 三种认证、证书生命周期、四平台分发包、SAS 解析 | IKEv2 黄金文件 + 解析器样例全绿 |
| **P5 运维面** | 指标/事件/审计、备份恢复+迁移包、DNS 四档（含每隧道代理端口与泄露检测）、打包（install/systemd/fpk/sudoers）、升级迁移、卸载 | 安装脚本在干净 Debian 容器内可演练（非真隧道） |
| **P6 打磨** | 全站视觉与文案、i18n（zh/en）、图标、文档（用户手册+排障手册）、真机验收清单 | 文档齐全；L4 清单交付 |

**P0–P2 是 MVP 的脊梁**：先把"能安全启停 + 能正确分流 + 可回滚"做实，再加协议。site-to-site 之所以放 P2，是因为它只是"策略路由的一个特例"（不 masquerade + 转发放行 + 对端带子网），与路由引擎同期做才不会返工。

---

## 18. 风险与未决

| 风险 | 影响 | 缓解 |
|---|---|---|
| fnOS 内核缺 `wireguard` 模块 | WG 走用户态，性能下降 | Doctor 探测 + 自动切 `wireguard-go` + UI 明示性能差异 |
| fnOS 用 `iptables-legacy` 与 nft 混用 | 规则可能不生效或与防火墙打架 | Doctor 报风险；只写自有 nft 表；不自动改系统后端 |
| fnOS 自带网络服务与我们抢接口/路由 | 隧道抖动 | 接口名隔离 `fnv-*`；不触碰系统表 255/254/253；规则优先级 10000+ |
| `swanctl --list-sas` 输出格式随版本漂移 | 状态解析失败 | 解析器多版本样例 + 解析失败降级为"未知态"并提示，不误报 up |
| OpenVPN `user nobody` 与 socket 写权限 | 状态/踢人失效 | run 目录预置属主与 0750；启动时自检写权限 |
| 管理面被 VPN 策略误伤 | 用户锁死自己 | 编译期硬拒绝（不变量 4）+ 每次 apply 前 `ip route get` 校验管理端口 |
| fpk 壳的执行身份/`extra-groups` 未验证 | 壳可能起不来 | 标注"需真机验收"；壳失败不影响主路径（Web 仍可直连） |
| 无特权环境无法验证真隧道 | 交付可信度 | 明确分层声明 + L4 清单 + DryRun 全链路证明控制面正确 |

**已决（2026-12-07 用户拍板）**

| # | 问题 | 决定 | 落地要求 |
|---|---|---|---|
| F1 | 证书默认算法 | **ECDSA P-384** 为默认，UI 提供切 RSA-2048 | OpenVPN/IKEv2 新实例默认 P-384；已有实例不自动迁移，仅在"重建 PKI"时提示 |
| F2 | TOTP 2FA | **默认关闭**，首次登录后引导开启 | 概览页一次性提示卡（可关闭）；开启时展示恢复码并要求保存 |
| F3 | 管理端口 | 默认 `8099`，用户确认无冲突 | Doctor 启动时查占用；冲突则拒绝启动并提示改 `config.toml` |
| F4 | 备份是否含主密钥 | **默认不含** | 见 §13 迁移模式：跨机迁移需显式「迁移包」（含主密钥，二次确认 + 独立强口令） |
| F5 | fpk 特权方式 | **窄授权 sudoers**（四条 systemctl 命令），不做 setuid | 见 §15.2；`sudoers.d` 文件 0440 root:root，安装时按 `visudo -c` 校验 |
| F6 | DNS 归属 | **接受 v1 方案**：域名分流 + 上游绑隧道 + 每隧道 DNS 代理端口 + UI 明示缺口 + DNS 泄露检测；**不上 eBPF** | 见 §8.5；`DNS_LEAK_RISK` 检测纳入 Doctor；eBPF 方案不在任何期次内 |
| F7 | 站点到站点节奏 | **P1 只做设备接入**；site-to-site 推至 **P2** 与策略路由同期 | 数据模型（`allowed_cidrs`、不 masquerade 开关）在 P1 就要预留字段，避免 P2 改表 |

**无待确认项**。spec 自本版起为实现基线；实现中若发现与事实冲突，按"先改 spec、再改代码"的顺序处理，并在此表追加 Fn 记录。

---

## 19. 决策记录（简）

| # | 决策 | 理由 | 替代方案与否决原因 |
|---|---|---|---|
| D1 | 不用 Docker，宿主原生 + root 服务 | 用户明确要求；容器对 NET_ADMIN/IPv6/内核模块仍有边界 | fpk 内 run-as root（fnOS 不允许第三方）；setuid helper（面更大） |
| D2 | Go + 单二进制 + 内嵌 SPA | 零运行时依赖、交叉编译、fpk 友好 | Node（fnOS 需装运行时）/Python（依赖与版本漂移） |
| D3 | 策略路由 + 多路由表，而非"唯一出口仲裁" | 多 VPN 各有虚拟网卡，本就该并存（软路由语义） | 单出口互斥（会强迫用户关掉其他隧道） |
| D4 | `Table = off` + 自管路由 | 防止 `wg-quick` 抢默认路由，保证策略引擎独占路由权 | 依赖 wg-quick 自动路由（多隧道必冲突） |
| D5 | 自建 nft 表，按事务整表装载 | 原子、可回滚、不污染他人规则 | 逐条 iptables（中间态/竞态/可能 flush 他人链） |
| D6 | 变更必须 Plan→Apply（plan_hash 校验） | 防"看到 A 执行 B"，让破坏性操作可审计 | 直接应用（NAS 上事故成本高） |
| D7 | 开机不阻塞 + boot_guard 自动回滚 | fnOS 已有开机卡死前车之鉴 | 常规 `Requires=` 强依赖（失败即卡 boot） |
| D8 | 密钥静态加密，主密钥落盘而非口令派生 | 无人值守自启是 NAS 的核心场景 | 口令派生（重启后隧道全挂，需人解锁） |
| D9 | 默认备份不含主密钥，跨机迁移走显式「迁移包」 | 备份文件泄露≠全部密钥泄露；迁移仍可行但有强门槛 | 备份含主密钥（一次文件泄露=全部身份被接管） |
| D10 | fpk 用窄授权 sudoers，不用 setuid helper | 权限面最小、可 `visudo -c` 校验、无需 root 发布身份 | setuid（fnOS 安全策略更易拦，SUID 本体是攻击面） |
| D11 | 证书默认 ECDSA P-384，可切 RSA-2048 | 现代默认、握手更快；老客户端可切 | 默认 RSA（体积大、握手慢，但零兼容问题） |
| D12 | DNS 不做按进程归属，只做域名分流+上游绑隧道，并明示缺口 | 纯 netfilter 层无法归属请求者；eBPF 依赖 BTF，fnOS trim 内核不可断言，静默退化更危险 | 假开关（看起来能设、实际不生效） |
| D13 | 状态机建模 `degraded` | 隧道活着但出不去是最常见真实态，糊成 `up` 会误导排障 | 只有 up/down（用户看到绿点却上不了网） |

---

## 20. 附录

### A. 三种"一键"路径的用户视角

| 场景 | 点击序列 |
|---|---|
| 让手机连回家 | 新建 → WireGuard → 服务端 → 设端口/网段 → 应用 → 对端"新增设备：手机" → 扫 QR |
| 让 NAS 出海 | 新建 → 导入现有配置（粘贴 `.conf`/`.ovpn`/`.sswan`）→ 选"全量/分流" → 应用 |
| 双线冗余 | 已有两条客户端隧道 → 新建策略"全部出网" → 候选 `[ovpn-主, wg-备]` → 探测 5s/3 次 → 应用 |
| 只有某些程序走 VPN | 新建策略 → 分类"进程 = qbittorrent.service" → 候选 `[wg-出海]` → 应用 |

### B. 事件类型（`events.kind`）

`profile.created/updated/deleted`、`profile.state_changed`、`profile.apply_failed_rolled_back`、`peer.added/removed/revoked`、`peer.quota_exceeded`、`policy.created/updated/deleted`、`policy.switched`、`tunnel.degraded/recovered`、`drift.detected`、`cert.expiring`、`dns.taken_over/restored`、`auth.login/login_failed/password_changed/totp_enabled`、`backup.created/restored/migration_exported`、`key.rotation_required`、`system.doctor_ran`、`system.upgrade_migrated`、`boot_guard.tripped`、`autostart.disabled`、`boot.completed`

### C. 错误码（稳定标识）

`PORT_IN_USE`、`CIDR_OVERLAP`、`IFACE_CONFLICT`、`MARK_EXHAUSTED`、`DEPENDENCY_MISSING`（含缺失包名与 apt 命令）、`PRIVILEGE_MISSING`、`DRIVER_UNSUPPORTED`、`SPEC_INVALID`、`IMPORT_UNRECOGNIZED`、`IMPORT_PARTIAL`、`PLAN_STALE`、`APPLY_ROLLED_BACK`、`PROBE_UNKNOWN`、`POLICY_MANAGEMENT_CONFLICT`、`DNS_TAKEOVER_FAILED`、`AUTH_LOCKED`、`READONLY_SESSION`

### D. 术语中英对照

实例/Profile、对端/Peer、策略/Policy、出口/Egress、隧道/Tunnel、体检/Doctor、变更计划/Plan、代际/Generation、回滚/Rollback、漂移/Drift
