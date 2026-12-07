package probe

import (
	"strconv"
	"strings"
	"time"
)

// nonePlaceholder 是 `wg dump` 用来表示「该字段为空」的字面量。
const nonePlaceholder = "(none)"

// 各行的列数。`wg` 有两种真实输出形态，探针都要能读：
//
//	`wg show <iface> dump`（无 iface 前缀）:
//	    interface: private-key public-key listen-port fwmark                 → 4 列
//	    peer:      public-key psk endpoint allowed-ips handshake rx tx ka    → 8 列
//	`wg show all dump`（每行带 iface 前缀）:
//	    interface: iface + 上面 4 列                                          → 5 列
//	    peer:      iface + 上面 8 列                                          → 9 列
//
// 因此判定规则是「列数」而不是「位置」：interface 行只有 4/5 列，peer 行是 8 列或 ≥9 列。
// 两者没有交集，顺序颠倒也不会互相误判。
const (
	ifaceColsShort = 4
	ifaceColsLong  = 5
	peerColsShort  = 8
	peerColsLong   = 9
)

// ParseWGDump 解析 `wg show … dump` 的输出。
//
// 健壮性契约（硬约束 1）：
//   - 任何畸形输入都**不得 panic**，也**不得**因为某一行字段数不对就整份失败；
//     坏行跳过，好行照常解析。本函数当前恒返回 nil error（保留 error 返回位以便将来
//     加入「整份输出超限」这类真·致命错误）。
//   - 时间戳 `0`（以及负数/非数字）解析为**零值** time.Time，表示「从未握手」。
//     绝不能变成 1970 年——那会让 UI 显示「52 年前握手」。
//   - `(none)` 占位（endpoint / preshared-key / allowed-ips / keepalive）映射为**空值**，
//     而不是字面量字符串。
//
// 关于 Unobserved：本函数只负责「解释一段已拿到的输出」，它本身永远不是未观测；
// Unobserved 只由 WireGuard.Collect 在 DryRun 拿不到注入输出时置位。
func ParseWGDump(out, iface string) (Status, error) {
	st := Status{Iface: iface, CollectedAt: time.Now().UTC()}

	for _, raw := range strings.Split(out, "\n") {
		// 兼容 CRLF（配置被 Windows 编辑过、或日志被二次保存）。
		line := strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}

		switch {
		case len(f) == ifaceColsShort:
			// 无 iface 前缀的 interface 行：命令已把作用域限定在 iface 上。
			st.Present = true

		case len(f) == ifaceColsLong:
			// 带 iface 前缀的 interface 行：只认本接口。
			if f[0] != iface {
				continue
			}
			st.Present = true

		case len(f) == peerColsShort:
			// 无 iface 前缀的 peer 行（`wg show <iface> dump` 形态）。
			ps, ok := parsePeer(f)
			if !ok {
				continue
			}
			st.Peers = append(st.Peers, ps)
			// 有本接口的 peer 行，就证明接口存在——即使 interface 行被截断/丢失。
			st.Present = true

		case len(f) >= peerColsLong:
			// 带 iface 前缀的 peer 行（`wg show all dump` 形态）：只认本接口。
			if f[0] != iface {
				continue
			}
			ps, ok := parsePeer(f[1:])
			if !ok {
				continue
			}
			st.Peers = append(st.Peers, ps)
			st.Present = true

		default:
			// 列数既不是 interface 也不是 peer：坏行，跳过，不影响其它行。
			continue
		}
	}

	return st, nil
}

// parsePeer 解析 peer 字段（f[0]=public-key，依次 psk/endpoint/allowed-ips/handshake/rx/tx/keepalive）。
//
// 只在 public-key 为空时判定为坏行（返回 ok=false）：那说明这行不是真 peer，
// 收进来会让上层凭空多出一个「空对端」。其余字段缺失或非法都降级成零值，
// 因为对端的存在性比它的流量数字更重要。
func parsePeer(f []string) (PeerStatus, bool) {
	if len(f) == 0 || f[0] == "" {
		return PeerStatus{}, false
	}
	ps := PeerStatus{PublicKey: f[0]}
	if len(f) > 2 {
		ps.Endpoint = cleanValue(f[2])
	}
	if len(f) > 3 {
		ps.AllowedIPs = splitAllowedIPs(f[3])
	}
	if len(f) > 4 {
		// 只接受正数：`wg` 用 0 表示「从未握手」，负数/垃圾同样按零值处理，
		// 而不是把时钟拨到 1970 或 1969。
		if hs, err := strconv.ParseInt(f[4], 10, 64); err == nil && hs > 0 {
			ps.LatestHandshake = time.Unix(hs, 0).UTC()
		}
	}
	if len(f) > 5 {
		ps.RxBytes = parseCount(f[5])
	}
	if len(f) > 6 {
		ps.TxBytes = parseCount(f[6])
	}
	return ps, true
}

// cleanValue 把 `wg` 的空值占位映射成空字符串。
func cleanValue(v string) string {
	if v == nonePlaceholder {
		return ""
	}
	return v
}

// splitAllowedIPs 把逗号分隔的 CIDR 列表拆开；`(none)`/空串得到 nil（不是 [""] 或 ["(none)"]）。
func splitAllowedIPs(v string) []string {
	if v == "" || v == nonePlaceholder {
		return nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" || part == nonePlaceholder {
			continue
		}
		out = append(out, part)
	}
	return out
}

// parseCount 解析字节计数。解析失败一律记 0（流量数字是观测细节，不能让整行作废）。
func parseCount(v string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
