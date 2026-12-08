# P2 真机验收清单（需 fnOS 设备或带 NET_ADMIN 的 VM）

> 状态：**本清单的每一项都还没有在本开发机验证过。**
> 开发机没有 `NET_ADMIN`、没有 `root`、没有内核里的 `inet fnosvpn` 表，也没有第二个站点。
> 全部自动化测试都只覆盖**控制面**（"会不会发命令 / 发什么命令 / 失败后状态有没有漂移"），
> 数据面必须在真机上逐条勾选。

填写方式：每条勾选前把 `输出` 一栏的实际结果抄进工单；失败时按「失败时怎么办」处置，
**不要**把失败项留着不勾——未勾选表示"未验证"，不是"没问题"。

设备信息（勾选前填一次）：

| 项 | 值 |
| --- | --- |
| 设备 / 型号 | |
| fnOS 版本 | |
| 内核版本（`uname -r`） | |
| nft 版本（`nft --version`） | |
| iproute2 版本（`ip -V`） | |
| `$DATA`（fnosvpn 的 data_dir） | 默认 `/var/lib/fnosvpn` |

下文命令统一用这几个变量：

```bash
DATA=/var/lib/fnosvpn                 # 与 config.toml 的 data_dir 一致
RULESET=$DATA/run/ruleset.nft         # 规则集文本（netctl 每次装载都会写这一份）
NFT="nft -f"                          # 便于整体替换
```

### 前置：取得 `$COOKIE` 与 `$CSRF`（需要 `jq`）

本清单里凡是读写管理 API 的条目（A3、D3、G1、G2、H3）都用这两个变量。
`$COOKIE` 是 curl 的 **cookie jar 路径**（不是 Cookie 头的值）：这样既能把会话写到文件，
又能直接用 `-b "$COOKIE"` 复用，不必手工抄一串 Cookie。`$CSRF` 来自登录响应的 `csrf` 字段。

```bash
# ① 登录：把会话写进 cookie jar，同时取出 CSRF（口令就是首次启动时打印的那个）
COOKIE=/tmp/fnv-cookie.jar
CSRF=$(curl -sk -c "$COOKIE" -X POST https://127.0.0.1:8099/api/v1/auth/login \
        -H 'Content-Type: application/json' -d '{"password":"<管理口令>"}' | jq -r .csrf)

# ② 自检：能读到会话与 CSRF 才算前置就绪（都应该有非空输出）
[ -s "$COOKIE" ] && echo "cookie ok" || echo "cookie MISSING"
[ -n "$CSRF" ] && echo "csrf=${CSRF:0:8}…" || echo "csrf MISSING"

# ③ 验证：带会话读一个只读端点（期望 200 + JSON）
curl -s -b "$COOKIE" https://127.0.0.1:8099/api/v1/auth/me | jq .
```

注意：
- 登录端点对错误口令返回 401 并且**不写** cookie jar → 上面第 ② 步会告诉你"缺前置"，
  不要带着空 `$COOKIE` 继续下面的条目（否则你看到的是 401，不是真实结论）；
- 写操作（D3、H3）必须同时带 `X-CSRF-Token: $CSRF`，只带 Cookie 会得到
  `403 CSRF_INVALID`——那是预期行为，不是登录失效；
- 会话有有效期：长时间勾选过程中如果突然全部变 401，重跑 ① 即可。

---

## A. 规则集装载与幂等

### A1. `nft -c -f` 接受三段式前导（回滚脚本的形态）

回滚脚本的前导是**三段**：来源注释头 → `delete table inet fnosvpn` → `table inet fnosvpn { … }`。
这不是 `nft list` 的原样输出（原样输出在表已存在时会 `File exists`），必须确认内核接受这种组合。

```bash
# ① 正向规则集（netctl 每次装载都写这一份）
sudo $NFT $RULESET; echo "forward rc=$?"

# ② 回滚形态：引擎在**失败回滚**时写 $DATA/run/ruleset.nft.rollback
#    （注意后缀是 .rollback，与 ruleset.nft 分开：失败时 ruleset.nft 正是那份坏文件）
ls -l $DATA/run/
sudo nft -c -f $RULESET.rollback; echo "rollback precheck rc=$?"

# ③ 没有回滚文件时（还没失败过），手工造一份同形态脚本验证前导
{ echo '# fnosvpn rollback (manual acceptance test)'
  echo 'delete table inet fnosvpn'
  nft list table inet fnosvpn
} > /tmp/fnv-rollback.nft
sudo nft -c -f /tmp/fnv-rollback.nft; echo "manual rc=$?"
```

期望输出：
- 三条 `rc=0`；
- `nft -c -f` **不产生任何输出**（`-c` 只检查，不提交）；
- 回滚脚本的第一条语句是 `delete table inet fnosvpn`，紧接着才是 `table inet fnosvpn { … }`。

失败时怎么办：
- `rc=1` + `File exists` → 前导里缺 `delete table`，或你在**同一份脚本**里既 delete 又定义但顺序错了；
  这是 `netctl.normalizeNftSnapshot` 的回归，先别上线，按 `internal/netctl/nft_test.go` 的黄金用例对齐。
- `rc=1` + `syntax error` → 抄下报错行号，对照 `internal/policy/render_nft.go` 的渲染顺序
  （`chain → set → rule` 的定义顺序不能混）。

### A2. 同一份规则集重复装载两次不报错（幂等）

```bash
sudo $NFT $RULESET; echo "first rc=$?"
sudo $NFT $RULESET; echo "second rc=$?"
sudo nft list table inet fnosvpn | head -20
```

期望输出：两条 `rc=0`，第二次装载后 `nft list` 的链与集合**没有重复**（集合数量不翻倍）。

失败时怎么办：
- 第二次 `rc=1` 且报 `File exists` / `already exists` → 规则集里用了 `add`/`create` 而不是覆盖式写入，
  或者前导缺少 `delete table`。这会让"故障切换"变成"只能切一次"，必须修。
- 集合翻倍 → `RenderNft` 里集合名带了随代际变化的后缀，请回到 `policy.Compile` 的集合命名（必须稳定）。

### A3. 计数器随流量增长；`policy.switched` 事件能看到从/到

```bash
# 制造流量（换成一台走隧道的客户端）
ping -c 5 -I fnv-wg1 1.1.1.1
sudo nft -j list table inet fnosvpn | jq '.nftables[] | select(.counter) | {comment: .counter.comment, packets: .counter.packets}'
# 事件流（管理 API，需会话 Cookie）
curl -s -b "$COOKIE" 'https://127.0.0.1:8099/api/v1/events?limit=50' | jq '.events[] | select(.kind|startswith("policy.swit")) | {at,kind,policy_id,message,detail}'
```

期望输出：
- 计数器 `packets > 0`，且**只**在命中流量策略的那条规则上增长（guard 的 counter 也会涨——它是首条）；
- `policy.switched` 的 `detail` 里能看到 `from`/`to`（哪条隧道切到哪条）。

失败时怎么办：
- 计数全 0 → 规则没被命中：先看 `ip rule` 有没有我们的 fwmark 规则（B1/B2），再看 nft 链是不是空。
- 只有 guard counter 增长 → 策略规则排在 guard 之后但 mark 值写错（对照 `routing/state` 的 `tunnels[].mark`）。

---

## B. 内核观测的字段形状（`-j` 输出）

这两条决定了"我们的解析器读得对不对"。若形状与预期不同，`routing/state` 会报
`problems`，并且 apply 会 fail-closed（这是对的行为，但需要按下面的形状修解析）。

### B1. `ip -j rule show` 的字段名与 `table` 类型

```bash
ip -4 -j rule show | jq '.[0:4]'
# 只看我们自己的规则（prio 9900.. 与 10001..）
ip -4 -j rule show | jq '.[] | select(.priority >= 9900) | {priority,src,dst,fwmark,table}'
```

期望输出（形状，值随环境不同）：

```json
[
  {"priority":0,"src":"all","table":"local"},
  {"priority":32766,"src":"all","table":"main"},
  {"priority":9900,"dst":"192.168.10.10","table":"main"},
  {"priority":10001,"fwmark":"0x5601/0xffff","table":1001}
]
```

要点：
- `table` **可能是字符串**（`local` / `main`）**也可能是数字**（自定义表 1001）；
- 源/目的选择器的键是 `src`/`dst`（老版本 iproute2 可能给 `from`/`to`，解析器两者都认）；
- `fwmark` 保留**掩码**（`0x5601/0xffff`），我们的解析会剥掉掩码再判归属。

失败时怎么办：
- 出现在 `problems` 里的 `invalid character` / `cannot unmarshal` → 把 `jq .` 的原始输出贴进工单，
  改 `internal/netctl/snapshot.go` 的 `parseRuleJSON`（**不要**改成"猜"：解析不出就该报未观测）。
- `fwmark` 为空但规则明显是我们的 → 可能是用 `ip rule add pref 10001 lookup 1001`（漏了 fwmark），
  这条规则算"外来条目"，Doctor 的 `routing-rules` 会 warn。

### B2. `ip -j route show table <N>` 的形状

```bash
ip -4 -j route show table 1001 | jq .
ip -4 -j route show table main | jq '.[0:3]'
```

期望输出：

```json
[
  {"dst":"default","gateway":"10.0.0.1","dev":"fnv-wg1","prefsrc":"10.181.0.2","metric":100,"table":1001}
]
```

要点：
- 按表查询时 `table` 字段**常被过滤掉** —— 解析器会用查询用的表号补上；
- `[]`（空数组）是**有效观测**（表存在但没有路由）；
- 空 stdout + `rc=0` 在 live 下也算观测到"空表"，在 dry-run 下算未观测（这是刻意的差别）。

失败时怎么办：
- `rc=2` + `Error: ipv4: FIB table does not exist` → 该表还没被创建（尚未 apply 过 / 隧道未上线），
  属于正常现象，但 `routing/state` 会把该表标成未观测 —— 先确认 `ip rule` 里是否真的没有指向它的规则。
- 字段名不是 `prefsrc` 而是 `src` → 解析器两者都认，无需处理。

---

## C. 打标与路由决策（`SO_MARK` / `SO_BINDTODEVICE`）

### C1. `SO_MARK` 真的生效：带 mark 的探测走自己的隧道

```bash
# 用该隧道自己的 mark 查内核决策（N = 隧道 idx，mark = 0x5600 | N）
ip -4 route get 1.1.1.1 mark 0x5601
# 逐条核对：每个隧道的 mark 都应指向自己的表/接口
for m in 0x5601 0x5602 0x5603; do echo "== $m"; ip -4 route get 1.1.1.1 mark $m; done
```

期望输出：

```
1.1.1.1 dev fnv-wg1 table 1001 src 10.181.0.2 mark 0x5601 uid 0
```

每个 mark 的 `dev` 必须等于**它自己**的隧道接口，`table` 必须等于 `1000+idx`。

失败时怎么办：
- 全部走同一个 `dev` → fwmark 规则的**掩码**写错了（用 `0xff00` 会让首条规则吃掉所有打标流量）。
  `ip -4 -j rule show` 里必须是 `0x560N/0xffff`（全掩码）；这是 spec N4 的硬约束。
- `dev` 是 `eth0`/`br0` → 该 mark 没有规则，流量回落 main 表；检查 `routing/state` 的 `rules[]`。
- 报 `RTNETLINK answers: Network is unreachable` → 表里没有 default 路由（隧道未起或 apply 未成功）。

### C2. `route del … table main` 在"本来就匹配不到"时的退出码

撤销陈旧站点路由用的是精确 `del`（dst + dev + table 全精确），它天然会碰到"路由已经不在了"。
`exec` 层用 `AcceptExitCodes=[2] + AcceptStderr("No such"/"Cannot find")` 放行——需要在真内核上确认这两个串。

```bash
# 造一条不存在的主表路由，看退出码与 stderr
sudo ip -4 route del 192.168.99.0/24 dev fnv-wg1 table main; echo "rc=$?"
# 对照：一个真正存在、且 dev 匹配的路由（先 replace 再 del）
sudo ip -4 route replace 192.168.99.0/24 dev fnv-wg1 table main
sudo ip -4 route del 192.168.99.0/24 dev fnv-wg1 table main; echo "rc=$?"
```

期望输出：
- 第一条 `rc=2`，stderr 含 `No such process` 或 `Cannot find device` 一类的串；
- 第二条 `rc=0`（真删掉了）。

失败时怎么办：
- 第一条 `rc=2` 但 stderr 是 `Operation not permitted` → **不是**"不存在"，而是权限问题；
  我们的匹配串（`No such`/`Cannot find`）不会放行它 → apply 会失败。这正是期望行为，
  请以 root/带 CAP_NET_ADMIN 运行，不要放宽匹配串。
- `rc=1`/`rc=255` → 记下完整 stderr，按它调整 `AcceptExitCodes`（**只加这一种**形态，
  绝不把 `2` 无条件放行：ESRCH 与 EPERM 同为 2）。

---

## D. 站点到站点（双 NAS）

前置：两台 fnOS 各建一个 server 实例，互为 `kind=site` 对端，各自在**对端**里填对方 LAN 网段
（`allowed_cidrs`），并在两端把「站点到站点」的 `no_masquerade` 打开。

### D1. 双 NAS 站点互通（两端 LAN 互访）

```bash
# 在 A 的 LAN 客户端上（不是 NAS 本机）
ping -c 5 192.168.50.10          # B 的 LAN 里的一台机器
traceroute -n 192.168.50.10      # 期望第一跳是 A 的内网网关，之后经隧道
# 在 A 的 NAS 上确认主表路由与隧道接口
ip -4 route show table main | grep -E '192.168.50.0/24|fnv-'
```

期望输出：`ping` 5/5 通；A 的 main 表里有 `192.168.50.0/24 dev fnv-wgN`；B 侧能看到来自 A LAN 的流量。

失败时怎么办：
- ping 不通但隧道 up → 依次查：① 两端 `allowed_cidrs` 是否互相包含对方 LAN；
  ② 两端 `net.ipv4.ip_forward=1`；③ 对端防火墙是否放行 LAN→LAN；
  ④ `ip route get 192.168.50.10 from <A的LAN地址>` 在 A 上看选了哪条出口。
- 通但只有 NAS 自己能访问 → 客户端没有路由回来：这是 `no_masquerade` + 对端缺回程路由的典型症状（见 D2）。

### D2. `no_masquerade` 保留源地址

```bash
# 在 B 的 NAS 上抓包，同时在 A 的 LAN 客户端上 ping B 的 LAN
sudo tcpdump -ni fnv-wg2 'icmp and net 192.168.50.0/24' -c 5
```

期望输出：`ICMP echo request` 的源地址是 **A 的 LAN 地址**（如 `192.168.10.20`），
而不是 A 的隧道地址（`10.181.0.x`）。规则集里该隧道**不应**有 `masquerade`。

失败时怎么办：
- 看到源地址是 `10.181.x.x` → masquerade 仍在生效：检查该实例的
  `nft list chain inet fnosvpn postrouting`（应只有 `no_masquerade=false` 的隧道有 masq 规则），
  以及 `routing/state` 里该 tunnel 的 `masquerade` 字段；改了 `no_masquerade` 之后**必须重新 apply**（只改库不生效）。
- 抓不到包 → 隧道没通或 B 侧接口名不同（`ip -br link | grep fnv-`）。

### D3. 站点网段与本机 LAN 冲突时拒绝保存

```bash
# 用 API（或控制台）把"本机 LAN 网段"填进站点对端
curl -s -b "$COOKIE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"bad-site","kind":"site","endpoint":"a.example.com:51820","allowed_cidrs":["192.168.10.0/24"]}' \
  https://127.0.0.1:8099/api/v1/profiles/<profile_id>/peers | jq .
```

期望输出：HTTP 422，`issues[]` 里含 `CIDR_OVERLAP`（或 `S2S_CIDR_CONFLICT`），
且 `GET /api/v1/profiles/<id>/peers` 里**没有**这条对端（不落库）。

失败时怎么办：
- 竟然建成了 → 立刻删除该对端并**不要 apply**：把本机 LAN 网段指向隧道会把管理面一起吸进站点
  （现象是"突然全断"）。这是 C1 的回归，优先修复再继续验收。

---

## E. 按进程分流（cgroup v2）

### E1. 只有被点名的进程走隧道

```bash
# 确认 cgroup v2（不是 v1）
stat -fc %T /sys/fs/cgroup            # 期望 cgroup2fs
# 找到目标进程的 cgroup 路径（相对 /sys/fs/cgroup）
cat /proc/$(pgrep -f qbittorrent)/cgroup | head -1
# 看规则集里是否真的生成了 cgroup 匹配（level = 路径分量数，spec D2）
sudo nft list chain inet fnosvpn mark_out | grep -n 'cgroupv2'
```

期望输出：
- 规则集里出现 `socket cgroupv2 level <N> "<path>"`，`<N>` = 路径的分量数（例如
  `system.slice/qbittorrent.service` → `level 2`）；
- 该进程的流量在对应 counter 上增长，而**其它进程**的流量落到后一条策略/直连。

失败时怎么办：
- 没有 cgroup 规则 → 该策略可能同时带了源/目标条件但仍未生成 `mark_pre`（cgroup 只在 output 钩子可用）。
  `routing/state` 的 `problems` 会有 `CLASSIFIER_CGROUP_LOCAL_ONLY` 一类的告警：转发流量（LAN 客户端）
  **无法**按进程匹配，这是已知边界，不要当 bug 修。
- `level` 与路径分量数不符 → `policy.CgroupLevel` 的回归（spec D2），装载会直接失败。

---

## F. 管理面可用性

### F1. 隧道全断时管理面仍可达（最要紧的一条）

```bash
# 先记下现状
ip -4 -j rule show | jq '.[] | select(.priority >= 9900 and .priority < 10000)'
ip -4 route get 192.168.10.10 mark 0x5601        # 期望 dev 不是 fnv-*
# 把所有隧道打断（模拟对端全掉线）
for i in $(ip -br link | awk '/fnv-wg/{print $1}'); do sudo ip link set "$i" down; done
# 从 LAN 客户端访问管理面
curl -sk -o /dev/null -w '%{http_code}\n' https://192.168.10.10:8099/api/v1/auth/me
# 再看守卫规则还在不在
ip -4 rule show | grep -E '^990[0-9]'
```

期望输出：
- `route get … mark` 的 `dev` 是 `lo`/`eth*`，**不是** `fnv-*`；
- 管理面返回 `200`（有会话）或 `401`（无会话）——重点是**能连上**；
- `ip rule` 里 9900..9915 的守卫规则在断线前后都在（它们不随隧道状态增删）。

失败时怎么办：
- 管理面连不上 → **物理/带外方式**接入，先 `ip -4 rule show` 看 9900 段：
  缺守卫规则说明规则集里没有 `to <mgmt> lookup main`，这是把用户锁在门外的最高危回归；
- 守卫规则在但仍不通 → 检查 `nft list chain inet fnosvpn mark_out` 首条是否 `tcp dport 8099 return`
  （端口维度豁免），以及 fnOS 自带防火墙是否在 INPUT 上丢了包。

---

## G. 故障切换 SLO（≤5s）

### G1. 主隧道断掉 → ≤5 秒切到备用

```bash
# 备用必须已在候选里（第 2 位）
curl -s -b "$COOKIE" https://127.0.0.1:8099/api/v1/routing/state | jq '{generation,tunnels:[.tunnels[]|{iface,active,health:.health.State}]}'
date +%s.%N; sudo ip link set fnv-wg1 down
# 轮询到切换发生
until curl -s -b "$COOKIE" https://127.0.0.1:8099/api/v1/routing/state | jq -e '.tunnels[] | select(.active) | .iface=="fnv-wg2"' >/dev/null; do sleep 0.2; done
date +%s.%N
curl -s -b "$COOKIE" 'https://127.0.0.1:8099/api/v1/events?limit=20' | jq '.events[] | select(.kind=="policy.switched" or .kind=="policy.switch_slow")'
```

期望输出：两个时间戳之差 **< 5s**（默认 1s × 3 次失败 ≈ 3s 检测 + 装载余量）；
`policy.switched` 出现且 `detail` 里有 from/to；**没有** `policy.switch_slow`。

失败时怎么办：
- > 5s 且有 `policy.switch_slow`（apply 返回 409 `SWITCH_SLOW` 也是它）→ 说明装载本身超预算：
  看 `ip -4 rule` 的条目数（>200 条会显著变慢）与 `ip rule` 是否需要清理；
- 切不过去 → 备用隧道的 `health.State` 是什么？若候选全 down，会按 `on_all_down` 走阻断或直连
  （`routing/state` 的 `hop_kinds` 会显示 `blocked`/`direct`）——那不是"切换失败"，是策略生效。

### G2. 主隧道恢复 → hold_down 后自动回切；`manual`/`never` 不回切

```bash
sudo ip link set fnv-wg1 up
sleep 35    # hold_down_s 默认 30
curl -s -b "$COOKIE" https://127.0.0.1:8099/api/v1/routing/state | jq '[.tunnels[]|{iface,active}]'
# 把策略改成 switchback=manual 后再来一次：不应回切
```

期望输出：`auto` 时 35s 后 `fnv-wg1` 重新成为 active；`manual`/`never` 时保持备用。

失败时怎么办：
- `auto` 不回切 → 检查 `recover_threshold`（默认 2）是否满足、探测目标是否可达；
- `manual` 竟然回切 → `policy.Decide` 的 Switchback 分支回归（这会破坏"手动确认"的语义，优先修）。

---

## H. 生命周期与共存

### H1. 重启后幂等重载，不留孤儿规则

```bash
# 记录重启前
sudo nft list table inet fnosvpn > /tmp/before.nft; ip -4 rule show > /tmp/before.rule
sudo systemctl restart fnosvpn
# 重启后（live 模式下引擎会把库里的策略重新编译装载一次）
sudo nft list table inet fnosvpn > /tmp/after.nft; ip -4 rule show > /tmp/after.rule
diff <(grep -c '' /tmp/before.rule) <(grep -c '' /tmp/after.rule) && echo "rule count same"
ip -4 rule show | grep -c 'fwmark 0x56'      # 期望等于隧道数，不是 2 倍
```

期望输出：`ip rule` 条数不翻倍、没有重复 priority；`nft list` 里集合与链的定义与重启前一致
（代数注释里的 generation 数字可以变）。

失败时怎么办：
- 条数翻倍 → 规则集装载前没有 `delete table` / ip 差量没走（`DiffRuleOps` 的回归）。
  孤儿规则会让"切换"逐渐变慢，最终破 5s 预算。
- 表存在但链是空的 → 装载只有前半段（nft 成功、ip 失败后回滚了一半），看 `routing.apply_failed` 事件。

### H2. 三个 `fnv-*` 接口并存时与 fnOS 自带防火墙互不覆盖

```bash
nft list tables | grep -E 'fnosvpn|filter'          # 我们的表与系统表必须并存
nft list table inet fnosvpn | head -5                # 我们的表里只有 fnosvpn 的链
nft list chain inet filter input | head -10           # 系统表没有被我们清空（不是 flush ruleset）
```

期望输出：`inet fnosvpn` 与系统表**同时存在**；我们从不执行 `flush ruleset`（全项目只在注释里出现）。

失败时怎么办：
- 系统表被清空 → 这是**灾难级**回归：说明有人写了 `flush ruleset`。立刻回滚版本，
  并按 `grep -rn "flush ruleset" internal/` 的期望（仅注释/测试）排查。

### H3. 管理端口写进策略 → 400，且库里没有脏数据

```bash
curl -s -b "$COOKIE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"name":"bad","match":{"ports":[{"proto":"tcp","from":8099,"to":8099}]},"egress":[{"priority":1}]}' \
  https://127.0.0.1:8099/api/v1/policies | jq '.error.code'
curl -s -b "$COOKIE" https://127.0.0.1:8099/api/v1/policies | jq '[.policies[].name]'
```

期望输出：`"POLICY_MANAGEMENT_CONFLICT"`，且策略列表里**没有** `bad`。

失败时怎么办：竟然入库了 → 不要 apply（编译期会拒绝，但 UI 会显示"已配置"造成误解）；
清理该行并修复 `validatePolicyForSave` 的顺序（守卫必须在落库前）。

---

## 自动化覆盖到哪一层（供对照，不替代上面的勾选）

| 清单项 | 自动化覆盖 | 覆盖到哪一层 |
| --- | --- | --- |
| A1 / A2 规则集幂等 | `internal/netctl`（黄金 argv）+ `TestInvariant1RepeatedApplyIsNoop` | 只到"发了什么命令"；**内核是否接受**未验证 |
| A3 计数器 | —— | 完全未覆盖（要真流量） |
| B1 / B2 `-j` 形状 | `internal/api/routing_test.go`、`internal/netctl/snapshot_test.go`（注入形状） | 解析器对**我们假设的形状**正确；真实内核输出未验证 |
| C1 `SO_MARK` | `TestInvariant2ManagementPortNeverHit`（管理面 mark 自检的**命令**） | 只到"发了 `ip route get … mark` 并读了输出"；socket 层是否真的打标未验证 |
| C2 `route del` 退出码 | `internal/driver/wireguard` 的站点撤销用例 | 只到 argv 与 `AcceptExitCodes`；真实 stderr 串未验证 |
| D1 / D2 站点互通 / no_masquerade | `TestInvariant5StaleSiteCIDRStaysSafe`、`TestApplyPersistsPrevSiteCIDRsAndRevokesStale` | 只到"生成/撤销了哪条主表路由"；端到端互通未验证 |
| D3 冲突拒绝 | `TestPolicySaveRejectsSiteConflict` | 已覆盖（纯控制面） |
| E1 cgroup | `internal/policy`（level = 分量数）+ Doctor 的 `routing-cgroup` | 只到渲染；按进程生效未验证 |
| F1 管理面 | `TestInvariant3…`（管理面自检失败会回滚） | 只到"发现不符会回滚"；断线可达性未验证 |
| G1 / G2 切换 | `internal/routing`（决策与预算，注入时钟） | 决策正确；真实检测/装载耗时未验证 |
| H1 / H2 / H3 | `TestInvariant6StalePlanHashIsRejected`、`TestCreatePolicyRejectsManagementConflict` | H1/H2 完全未覆盖（要重启真机） |
| `POST /routing/preview`（全局预览，供 A3/G1 的"先看哈希"用） | `TestRoutingPreviewEndpoint` | 已覆盖（哈希稳定 + 随库变更而变化）；"这个哈希真的能装上"仍要看 A1/A2 |

六条不变量 + 全局预览端点的哈希稳定性都在默认门禁里（不需要 build tag、不需要特权：

```bash
go test ./internal/api -run 'TestInvariant|TestRoutingPreviewEndpoint' -v
```

它们用 `exec.NewDryRun` + 注入伪内核输出，因此可以在任何机器上跑；真数据面仍然只能在本清单里验证。

---

## 已知边界（勾选时不要当成失败）

1. **cgroup 只对 output 钩子可用**：转发流量（LAN 客户端）无法按进程匹配（spec §8.5.3）。
2. **DNS 不随策略走**：P2 不实现 DNS 分流（属 P5）；流量走隧道而 DNS 走直连的泄漏风险需人工注意。
3. **回滚只退一代且不跨重启**：进程重启后没有"上一代"（`409 NO_PREVIOUS_RULESET` 是正确行为）。
4. **编号整理是显式动作**：`CompactIdx` 会让旧日志里的 idx 指向新实例，不随 apply 自动运行。
5. **接口指标只到 sysfs 累计值**：`routing/state` 给的是当前累计计数，不做采样聚合。
