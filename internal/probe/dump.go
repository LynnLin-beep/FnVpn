package probe

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// nonePlaceholder 是 `wg dump` 用来表示「该字段为空」的字面量。
const nonePlaceholder = "(none)"

// 列数分层（按列数严格分层，区间之间没有交集）：
//
//	4 列  interface：private-key public-key listen-port fwmark
//	              （或历史/注入形态：iface private-key listen-port fwmark）
//	5 列  interface：iface private-key public-key listen-port fwmark
//	8 列  peer     ：public-key psk endpoint allowed-ips handshake rx tx keepalive
//	9 列  peer     ：iface + 上面 8 列
//
// 其余列数（1–3、6、7、≥10）既不是 interface 也不是 peer，整行跳过。
const (
	ifaceColsShort = 4
	ifaceColsLong  = 5
	peerColsShort  = 8
	peerColsLong   = 9
)

// wgKeyRe 是 WireGuard 密钥的形状：32 字节 base64 = 43 个 base64 字符 + 一个 '='。
//
// 这个校验是**安全**措施，不是洁癖：`wg show all dump` 的 interface 行第 2 列是
// **服务端私钥**。若把 5 列行错当 9 列 peer 行解析，私钥会落进
// `PeerStatus.PublicKey` 并被 API 原样吐给前端。按列数分层 + 形状校验两道闸，
// 才能保证「私钥不可能出现在任何 Status 字段里」。
var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// wgKeyLooseRe 只用于 4 列「iface + 私钥 + 监听端口 + fwmark」这一历史/注入形态：
// 该形态的密钥可能来自测试注入或手工粘贴（会被截断），因此只校验「看起来是 base64」。
// 真实的 per-iface 4 列形态与 5 列形态一律用严格的 wgKeyRe。
var wgKeyLooseRe = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// ParseWGDump 解析 `wg show … dump` 的输出。
//
// 健壮性契约（硬约束 1）：
//   - 任何畸形输入都**不得 panic**，也**不得**因为某一行字段数不对就整份失败；
//     坏行跳过，好行照常解析。本函数当前恒返回 nil error（保留 error 返回位以便将来
//     加入「整份输出超限」这类真·致命错误）。
//   - 时间戳 `0`（以及负数）解析为**零值** time.Time，表示「从未握手」，
//     绝不能变成 1970 年——那会让 UI 显示「52 年前握手」。
//   - `(none)` 占位（endpoint / preshared-key / allowed-ips / keepalive）映射为**空值**，
//     而不是字面量字符串。
//
// 安全契约（I1）：
//   - interface 行（4/5 列）只用于 `Present=true`，**任何一列都不存入任何字段**；
//   - peer 行只认 8/9 列，且公钥必须是 44 字符 base64、handshake/rx/tx 必须可 ParseInt，
//     否则**整行跳过**（不报错、不猜）。
//
// 关于 Unobserved：本函数只负责「解释一段已拿到的输出」，它本身永远不是未观测；
// Unobserved 只由 WireGuard.Collect 在拿不到可信观测时置位。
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

		switch len(f) {
		case ifaceColsShort, ifaceColsLong:
			if !isInterfaceRow(f, iface) {
				continue
			}
			// interface 行只用来确认存在：首/次列是服务端私钥，
			// 因此一个字段都不拷贝进 Status（见 wgKeyRe 的注释）。
			st.Present = true

		case peerColsShort:
			// 无 iface 前缀的 peer 行（`wg show <iface> dump` 形态）。
			ps, ok := parsePeer(f)
			if !ok {
				continue
			}
			st.Peers = append(st.Peers, ps)
			// 有本接口的合法 peer 行，就证明接口存在——即使 interface 行被截断/丢失。
			st.Present = true

		case peerColsLong:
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
			// 1–3 / 6 / 7 / ≥10 列：既不是 interface 也不是 peer，整行跳过。
			continue
		}
	}

	return st, nil
}

// isInterfaceRow 判定 4/5 列行是否**确实是**本接口的 interface 行。
//
// 只做形状校验，不返回任何字段：调用方只拿它去置 Present。
func isInterfaceRow(f []string, iface string) bool {
	switch len(f) {
	case ifaceColsShort:
		if f[0] == iface {
			// 历史/注入形态：iface + 私钥 + 监听端口 + fwmark。
			// 密钥用宽松形状（见 wgKeyLooseRe 的原因）。
			return wgKeyLooseRe.MatchString(f[1]) && isPort(f[2]) && isFwmark(f[3])
		}
		// 真实 per-iface 形态：private-key public-key listen-port fwmark。
		return wgKeyRe.MatchString(f[0]) && wgKeyRe.MatchString(f[1]) && isPort(f[2]) && isFwmark(f[3])

	case ifaceColsLong:
		// all-dump 形态：iface + private-key public-key listen-port fwmark。
		return f[0] == iface &&
			wgKeyRe.MatchString(f[1]) &&
			wgKeyRe.MatchString(f[2]) &&
			isPort(f[3]) &&
			isFwmark(f[4])
	}
	return false
}

// parsePeer 解析 peer 字段（f[0]=public-key，依次 psk/endpoint/allowed-ips/handshake/rx/tx/keepalive）。
//
// 只有**整行可信**时才返回 ok=true：
//   - 公钥必须是严格的 44 字符 base64 形状；
//   - handshake / rx / tx 必须都能 ParseInt（`wg` 在这里不会输出 `(none)` 或字母）。
//
// 任一不满足就整行丢弃：宁可少报一个对端，也不能把一行来历不明的内容
// 当成对端（更不能用它把私钥之类的值搬进 API 响应）。
func parsePeer(f []string) (PeerStatus, bool) {
	if len(f) != peerColsShort {
		return PeerStatus{}, false
	}
	if !wgKeyRe.MatchString(f[0]) {
		return PeerStatus{}, false
	}
	hs, err := strconv.ParseInt(f[4], 10, 64)
	if err != nil {
		return PeerStatus{}, false
	}
	rx, err := strconv.ParseInt(f[5], 10, 64)
	if err != nil {
		return PeerStatus{}, false
	}
	tx, err := strconv.ParseInt(f[6], 10, 64)
	if err != nil {
		return PeerStatus{}, false
	}

	ps := PeerStatus{
		PublicKey:  f[0],
		Endpoint:   cleanValue(f[2]),
		AllowedIPs: splitAllowedIPs(f[3]),
	}
	// 只接受正数：`wg` 用 0 表示「从未握手」，负数同样按零值处理，
	// 而不是把时钟拨到 1970 或 1969。
	if hs > 0 {
		ps.LatestHandshake = time.Unix(hs, 0).UTC()
	}
	if rx > 0 {
		ps.RxBytes = rx
	}
	if tx > 0 {
		ps.TxBytes = tx
	}
	return ps, true
}

// isPort 报告 s 是否是可用的监听端口。
func isPort(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n >= 0 && n <= 65535
}

// isFwmark 报告 s 是否是合法 fwmark：`off` 或非负整数（十进制 / 0x 十六进制）。
func isFwmark(s string) bool {
	if s == "off" {
		return true
	}
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n >= 0
	}
	return false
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
