# 0.8.3

**修复「输入口令后立刻 401 · AUTH_REQUIRED」**

这是"登录 200、下一跳 401"，不是口令错（否则会是 `AUTH_BAD_CREDENTIALS`）。两个成因都修了：

1. **过期 Cookie 顶掉有效令牌**：中间件原先"读到 Cookie 就直接用"，浏览器里 12 小时 TTL 的
   旧 Cookie 不合法时立刻 401 —— 根本没看刚拿到的 Bearer 令牌。
   现在把 Cookie 与 Bearer 都作为**候选**逐个校验，任一有效即通过；全无效才 401。
2. **前端令牌只存 sessionStorage**：iframe/隐私模式/分区存储下 `setItem` 会抛异常，
   令牌没存住 ⇒ 后续请求没有 `Authorization` 头。现在内存里有一份权威副本，
   sessionStorage 只是"刷新后仍记得"的备份。

回归测试：旧 Cookie + 有效 Bearer → 200；两者都无效 → 401；仅有效 Cookie → 200（老客户端仍可用）。

# 0.8.2

**认证/限流的三处现场隐患**

1. **重置口令后必须重启才生效**：`Login` 用的是进程启动时缓存的口令哈希。
   现在每次登录都**以库为准**（读 SQLite 一个字符串，成本可忽略），
   `fnosvpn admin reset-password` 立即生效；读库失败时不会把"库读不到"记成"口令错"。
2. **改口令会创建无用会话**：原先用 `Login` 复核当前口令，每次都在 sessions 表里
   留一条永不使用的记录，还会清零失败计数（给撞库者开绿灯）。新增
   `VerifyPassword`（只校验、不建会话）供改口令使用。
3. **网关转发导致所有人共享一个失败计数**：fnOS 网关从 127.0.0.1 转发，
   原先 `RemoteAddr` 恒为回环 → 陌生人输错 5 次会把管理员一起锁 15 分钟，审计也看不出是谁。
   现在**来自回环**（127.0.0.1 / ::1）的请求采信 `X-Forwarded-For` 第一段；
   非回环来源仍不采信（直连时 XFF 是客户端可控的头）。

# 0.8.1

**修复"首次登录报 HTTP 404 not_found"**

根因：fnOS 网关把应用挂在 `/app/fnosvpn`（**没有尾斜杠**）时，前端用
`new URL(".", location.href)` 推断基址得到 `/app` —— 请求于是发到 `/app/api/v1/...`，
网关并不代理这个前缀，直接 404；而界面把"探测失败"当成"未登录"静默渲染登录页，
于是现象变成"能看见登录框、一提交就 404"。

- 新增 `apiBaseFrom(pathname)`：末段带扩展名才当文件取目录，否则**整个路径就是挂载点**
- 请求遇到 404 时，用父目录基址**重试一次**（404 表示未被路由、无副作用，重试安全）
- 启动探测失败（404/网络）不再静默回退登录页，改为"无法连接管理服务"面板：
  显示页面路径、实际请求基址、以及"改用「FnVPN（独立端口）」入口"的指引
- 新增 `npm run check:apibase`（6 条挂载点推断断言，含这个故障场景），已接入 CI

# 0.8.0

**一轮主动排障，修掉 5 个会在真机上报错的问题：**

1. **重启后隧道不恢复**（最严重）：`profiles.autostart` 从未被读取 —— NAS 一重启，
   WireGuard/OpenVPN/IKEv2 的接口全部消失而面板仍显示"已启用"。现在启动时会重放
   启用且允许自启的实例；重放时把代际归零，确保走"首次创建"而不是针对不存在接口的
   `wg syncconf`。
2. **OpenVPN 启动必失败**：`--writepid /run/fnosvpn/<id>.pid` 的目录没有任何代码创建
   （ENOENT）。pid/status 改落到 profile 目录。
3. **停止可能误杀**：原用 `pkill -F <pidfile>`，重启后 pid 被复用会杀掉无关进程。
   改为按**本实例唯一配置路径**匹配（`pkill -TERM -f -- "--config <conf>"`）。
4. **`.ovpn` 导入可能截断证书**：用 `strings.ToLower` 求下标时，非 ASCII 字符折叠后
   字节数变化会让切片错位（导出的证书"能导入但永远握手失败"）。改为逐字节 ASCII 小写。
5. **依赖安装可能卡死**：`apt-get` 在无 stdin 的服务进程里遇 conffile 提示会等到超时。
   加 `DEBIAN_FRONTEND=noninteractive` 与 `--force-confold/--force-confdef`。

另修：模拟模式下 IKEv2 状态曾谎称"已观测到未运行"（DryRun 返回空结果）→ 现在明确 unknown。

# 0.7.0

**依赖一键安装**（体检页）：

- 检测到缺 `openvpn` 或 `strongSwan` 时，体检页出现「一键安装」按钮
- 接口 `POST /api/v1/system/deps/install`：会话 + CSRF + 非只读；**包名白名单**
  （只接受 openvpn / strongswan，绝不接受客户端传入任意包名）；dry-run 模式直接拒绝
- 命令固定为 `apt-get install -y <pkgs>`，不经 shell；装完自动刷新体检

# 0.6.0

**策略路由接入多协议**（P2 的分流体系对三种协议统一生效）：

- 接口名按协议生成：WireGuard `fnv-wg<idx>`、OpenVPN `fnv-ovpn<idx>`；
  实例的 `iface` 以数据库记录为准（此前创建时一律写成 WG 名字）
- OpenVPN 的可达集：服务端 = 隧道网段 + 推给客户端的内网网段；客户端 = 0.0.0.0/0
- OpenVPN 客户端没有静态隧道地址（服务端动态分配）→ 仍可建 mark/table 规则
  （fwmark 已写进 client.conf），只是探测不绑源地址
- IKEv2 的 tun 由 charon 自管（名字不可预测）→ 明确**不参与**本面板的路由编译，
  避免生成指向不存在设备的 ip rule

# 0.5.0

**OpenVPN 客户端上线（粘贴 .ovpn 即接入）**

- 新建实例选 OpenVPN + 角色「客户端」→ 粘贴一份 .ovpn（含 `<ca>/<cert>/<key>` 内联段）
- 解析 `remote`/`proto`/`remote-cert-tls`，抽取内联证书；`script-security`/`up`/`down`/`plugin`
  这类会执行命令的指令**一律忽略**（导入的配置来自第三方，不能把它的钩子塞进我们的渲染结果）
- 缺内联证书会明确报 `INLINE_MISSING`（而不是笼统的「规格无法解析」）
- 客户端配置写入实例的 **fwmark**（`mark <n>`）：接入 P2 策略路由时隧道外层包不会被自己的
  ip rule 吸回去（自环）

至此三种协议齐备：WireGuard（服务端/客户端）、OpenVPN（服务端 + 客户端导入）、IKEv2（服务端）。

# 0.4.0

**IKEv2（strongSwan）服务端上线** —— 三种协议齐了：WireGuard / OpenVPN / IKEv2。

- 新建实例可选 **IKEv2**：填「本机 IKE 身份 + 客户端 IP 池 + 允许访问的本机网段」
- 「新增对端」生成该设备专属的 **预共享密钥（PSK）**，并给出三行接入信息
  （服务器 / 用户名=对端 ID / 密钥）——Windows、iOS、Android 用系统自带 IKEv2 客户端即可
- 服务端渲染一份 `swanctl.conf`：connections（IKE/CHILD 提案、dpd）、pools（虚拟 IP）、
  secrets（服务端默认密钥 + 每台对端的 identity:PSK）
- 启停：`swanctl --load-conns/--load-creds` 装载，`swanctl --terminate --ike` 停止
- 体检新增 `ikev2-strongswan`：缺 swanctl 或 charon 未运行都会给出可执行命令

前置条件：`apt install strongswan` 并让 charon 运行（`systemctl enable --now strongswan-starter`）。

# 0.3.0

**OpenVPN 服务端上线（原生，不用 Docker）**：

- 新建实例可选 **OpenVPN**：创建时自动生成 CA、服务端证书（带 SAN）与 tls-crypt 密钥，
  全部以 Sealer 密文入库（CA 私钥不落盘）
- 「新增对端」即签发客户端证书（CN=对端 ID，2 年）并分配隧道地址；
  返回**自包含 .ovpn**（内联 ca/cert/key/tls-crypt）
- 对端证书持续保存 → 支持**反复导出**：`GET /profiles/{id}/peers/{pid}/ovpn`（附件下载）
- 启停用 pidfile（`pkill -F` + `openvpn --daemon`），不依赖 systemd
- 体检新增 `openvpn-binary`（缺失时直接给出 `apt install openvpn`）与 `ikev2-strongswan`
- 已知限制：OpenVPN **客户端角色**暂未开放（可用导入 .ovpn 的方式）；二维码对含证书的大配置不适用，
  界面会明确提示「请下载 .ovpn」

前置条件：宿主机需安装 openvpn（应用内体检会提示）。

# 0.2.2

**修复"登录成功却立刻 401 · 会话已失效"**：

真机在 fnOS 桌面（iframe）里打开控制台时，浏览器会按第三方 Cookie 策略丢弃
`SameSite=Strict` 的会话 Cookie —— 登录 200，下一次请求就 401。

- 新增 **`Authorization: Bearer <token>`** 通道：登录/引导接口在响应体里回传会话令牌，
  前端存进 `sessionStorage` 并随每个请求发送；**不依赖 Cookie**，纯 HTTP 部署同样可用
- Cookie 仍会下发（供同源直连/反向代理场景），`SameSite` 从 Strict 降为 **Lax**
- 401 时自动清除本地令牌，避免拿着失效令牌反复重试
- CSRF 仍然必需：Bearer 只解决"会话身份"，不替代写操作的 CSRF 校验

# 0.2.1

**开箱即用 + 改口令入口**：

- 未设置口令时自动启用**默认口令 `111`**（argon2id 哈希落库，不改明文）
- 登录后界面**常驻警示条**提示仍在使用默认口令
- 新增「设置 → 修改管理员口令」：必须先验证当前口令，改成功后警示条自动消失
- 口令最小长度改为 3（保证 `111` 可用；安全兜底靠警示 + 登录失败 5 次锁定来源 15 分钟）

# 0.2.0

**首次使用改为「自己设口令」**（安装期不再生成随机口令）。

之前安装时会生成一次性口令并写进安装日志，但真机上那段日志并不会弹给用户看 ——
结果就是"装完却不知道用什么登录"。现在：

- 第一次打开控制台 → 引导页「设置管理员口令」（≥10 位，两次确认）
- 保存后直接进入，无需再登录一次
- 之后每次进入 → 输入该口令（失败 5 次锁定该来源 15 分钟）
- 忘记口令 → `sudo fnosvpn admin reset-password --config /…/config.toml`
- 接口：`GET /api/v1/auth/state`（是否需引导）、`POST /api/v1/auth/setup`（**仅在未设置时**可用，
  已设置返回 409，防止公开接口变成"任何人可改口令"的后门）

# 0.1.9

**排查能力 + 双入口兜底**（白屏/打不开时不再只能靠猜）：

- 每次启动与安装结束自动写 `runtime-report.txt`（在应用数据目录，文件管理可见）：
  uid / TRIM_* 路径 / `app.sock` 是否存在及权限 / `ui/config` 入口 ID 与 `desktop_applaunchname` /
  端口状态 / **TCP 与 Unix Socket 两路 `/healthz` 自检** / `serve.log` 尾部
- `FnVPN（独立端口）` 入口改为可见：网关异常时可用 `http://<NAS>:8099` 直接进入
- `cmd/main report` 可随时手动刷新报告

# 0.1.8

**修复"点开是白屏"**：页面只拿到 HTML、JS/CSS 在网关子路径下 404。

- 构建期把 JS/CSS **内联进 index.html**（`scripts/inline-web.py`，随 `npm run build` 自动执行）
  → 单文件自包含，任何挂载前缀都不再依赖相对路径解析
- 新增公开探针 `GET /healthz`（只回 ok/版本/运行时长）：打开 `<前缀>/healthz` 有 JSON
  就说明网关已通到进程，白屏就只剩前端问题
- 回归测试改为断言"必须内联、不得引用外部 assets"，并覆盖前缀下的 `/healthz`

# 0.1.7

**修复应用卡片没有「打开」（第二处，真因）**：

`manifest` 的 `desktop_applaunchname = fnosvpn.Application`，而 `ui/config` 里的入口 ID 是
`fnosvpn.main`。飞牛要求两者**逐字一致** —— 不一致时解析不到默认入口，卡片上就只剩「停用」，
图标也回退成占位图。

- `desktop_applaunchname` → `fnosvpn.main`
- 打包自检新增：入口 ID 必须出现在 `ui/config` 的 `.url` 键里，否则构建直接失败
- 版本号 0.1.7

# 0.1.6

**修复应用卡片没有「打开」按钮**（点了没反应的真因）。

官方布局约定：`app/` 对应安装后的 `target`（`TRIM_APPDEST`），桌面入口必须在 `app/ui/` 下。
此前我们把 `ui/` 放在**包根**（那是 Docker 应用的布局），安装后 `target/ui/config` 不存在，
飞牛因此从未注册入口 —— 应用在跑，但卡片上只有「停用」，没有「打开」。

- `build-fpk.sh`：`ui/config` 与 `ui/images/icon_{64,256}.png` 打进 `app/`（→ `target/ui/…`）
- 入口沿用统一网关：`gatewayPrefix=/app/fnosvpn`、`gatewaySocket=app.sock`、`type=iframe`
- 打包自检：`app.tgz` 内必须存在 `./ui/config`

# 0.1.5

**修复"点图标没反应"**：原来的入口是端口服务 + `type: url`（新标签页/外部 Web 视图），
在飞牛桌面窗口与手机 App 里打不开。改为官方推荐的**统一网关**入口：

- `ui/config`：`gatewayPrefix=/app/fnosvpn`、`gatewaySocket=app.sock`、`type=iframe`、`url=/app/fnosvpn`
- 服务端新增 `--listen-unix`：监听 `${TRIM_APPDEST}/app.sock`（0660，自动清理残留 socket）
- 生命周期脚本把它接上：`fnosvpn serve --listen-unix <target>/app.sock`
- 保留独立端口入口 `fnosvpn.direct`（`http://<NAS>:8099`）作为排障兜底（`noDisplay` 隐藏）
- 网关下复用 NAS 登录态，页面在桌面窗口内直接打开

# 0.1.4

**修复"应用在跑但打开是白屏"**：fnOS 网关可能把应用挂在子路径（`/app/<name>/…`）下转发，
而前端原先用站点根绝对路径（`/assets/…`、`/api/v1/…`），在子路径下全部 404。

- 前端：Vite `base: "./"` + API 基址改为"文档所在目录"，子路径与根路径都能工作
- 服务端：路由对挂载前缀透明（剥离 `/app/<name>` 再分发；未知路径回退 SPA）
- 安装向导文案：删除"需要一次 root 侧安装"，改为装完即可用
- 新增测试：`TestServedUnderGatewayPrefix`（页面 / 资源 / API 三路都要在前缀下命中）

# 0.1.3

**原生直装直启，不用 Docker**：应用声明 `run-as: root`，由应用自己管理守护进程
（`pidfile` + 看门狗，异常退出 2 秒自愈），因此不再需要 systemd unit、sudoers 或用户进 SSH。

- 安装完成即启动，管理员口令在安装结束时弹一次（`TRIM_TEMP_LOGFILE`）
- 数据、配置、主密钥全部放在应用数据目录（`TRIM_PKGVAR`），升级不丢
- 忘记口令：`sudo <应用目录>/scripts/reset-password.sh`
- 兼容兜底：若某版 fnOS 不允许 root 模式，自动退回"极窄 sudo + systemd unit"路径

# 0.1.2

**装完即可启用**：安装钩子如果以 root 运行，会自动完成 systemd unit 与 sudoers 安装、
生成本次管理员口令并启动服务；应用中心里点"启用/停用"不再需要手动 sudo。

- 新增 `fnosvpn admin reset-password --config /etc/fnosvpn/config.toml`：忘记口令时重置并打印一次
- 安装脚本 `scripts/install.sh` 支持 `--non-interactive`，口令写入 `TRIM_TEMP_LOGFILE`（应用中心可见）
- 默认监听改为 `0.0.0.0:8099`（首次安装生成配置时），装完可直接从局域网打开控制台
- 失败兜底：sudoers 缺失时 `cmd/main start` 会尝试直连 systemctl，并给出可复制的修复命令

# 0.1.1

元数据与署名调整，无功能变化。

- 开发者 / 发布者 / 源作者 / LICENSE 版权人统一为 **LynnLin-beep**
- 打包链路固定工具链（Go 1.23.4 + Node 24），版本号单一来源（`scripts/version.sh` 读 `fnpack.json`）
- 构建产物可复现：CI 会比对「源码构建」与「仓库内 fpk」；Release 只发布仓库内 fpk

# 0.1.0

首个公开版本。

## 功能

- **WireGuard 服务端**：多对端、可选预共享密钥、站点到站点子网、热加对端（`wg syncconf`，不断其它连接）、
  二维码与配置一次性分发。
- **WireGuard 客户端**：全量 / 分流 / 仅内网三档；`Table = off`，路由由策略引擎接管。
- **变更事务**：Plan（文件 + 命令 + 规则 diff）→ Apply（`plan_hash` 防 TOCTOU）→ 失败自动回滚到快照。
- **策略路由**：源 / 目标 / 端口 / 进程（cgroup v2）/ 兜底 分类；候选隧道有序、健康探测、故障切换与
  回切（auto/manual/never）；`on_all_down` 可选「阻断（推荐）」或「直连」。
- **站点到站点**：对端网段宣告、`no_masquerade`、双向网段冲突检测、陈旧网段精确撤销。
- **运维面**：环境体检、变更预览、事件与审计、路由自检（`ip route get ... mark`）、只读会话。

## 安装

应用中心安装后，需要执行一次 root 侧安装（放置 systemd unit 与极窄 sudoers）：

```bash
sudo /var/apps/fnosvpn/target/scripts/install.sh
```

首次启动的管理员口令只打印一次：`journalctl -u fnosvpn | grep 初始口令`。

## 已知问题

- 仅支持 WireGuard；OpenVPN / IKEv2 未实现。
- 无 boot_guard：重启不会自动拉起隧道。
- 真机未在 CI 验证，请按《真机验收清单》核对后再上生产。
- IPv6 站点路由未支持。
