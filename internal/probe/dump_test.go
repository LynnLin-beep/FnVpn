package probe

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// WireGuard 密钥形状：43 个 base64 字符 + '='（32 字节）。
var (
	keyA = strings.Repeat("A", 43) + "="
	keyB = strings.Repeat("B", 43) + "="
	keyC = strings.Repeat("C", 43) + "="
)

// peer9 拼一条带 iface 前缀的 9 列 peer 行（`wg show all dump` 形态）。
func peer9(iface, pubkey, handshake, rx, tx string) string {
	return iface + "\t" + pubkey + "\t(none)\t203.0.113.9:51820\t10.181.0.2/32\t" +
		handshake + "\t" + rx + "\t" + tx + "\toff\n"
}

// peer8 拼一条不带 iface 前缀的 8 列 peer 行（`wg show <iface> dump` 形态）。
func peer8(pubkey, handshake, rx, tx string) string {
	return pubkey + "\t(none)\t203.0.113.9:51820\t10.181.0.2/32\t" +
		handshake + "\t" + rx + "\t" + tx + "\toff\n"
}

// ifaceLegacy4 拼一条 4 列「iface + 私钥 + 端口 + fwmark」接口行（brief 注入形态）。
func ifaceLegacy4(iface, privateKey string) string {
	return iface + "\t" + privateKey + "\t51820\toff\n"
}

const dump = "fnv-wg1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t51820\toff\n" +
	"fnv-wg1\tBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t(none)\t203.0.113.9:51820\t10.181.0.2/32\t1700000000\t1024\t2048\t25\n" +
	"fnv-wg1\tCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\t(none)\t(none)\t10.181.0.3/32\t0\t0\t0\toff\n"

func TestParseWGDump(t *testing.T) {
	st, err := ParseWGDump(dump, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || st.Iface != "fnv-wg1" {
		t.Fatalf("present/iface: %+v", st)
	}
	if len(st.Peers) != 2 {
		t.Fatalf("peers: %d", len(st.Peers))
	}
	p := st.Peers[0]
	if p.Endpoint != "203.0.113.9:51820" || p.RxBytes != 1024 || p.TxBytes != 2048 {
		t.Fatalf("peer0: %+v", p)
	}
	if p.LatestHandshake.IsZero() {
		t.Fatal("handshake must be parsed")
	}
	if !st.Peers[1].LatestHandshake.IsZero() {
		t.Fatal("zero handshake must stay zero")
	}
}

func TestParseWGDumpAbsent(t *testing.T) {
	st, err := ParseWGDump("", "fnv-wg9")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("empty dump means absent")
	}
}

// TestParseWGDumpHandleOrderReversed 覆盖「interface 行与 peer 行同在一个 dump 里且顺序颠倒」：
// parser 不能靠「先看到 interface 行才认得 peer 行」，也不能把 peer 行错认成 interface 行。
func TestParseWGDumpHandleOrderReversed(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(dump, "\n"), "\n")
	reversed := lines[2] + "\n" + lines[1] + "\n" + lines[0] + "\n"

	st, err := ParseWGDump(reversed, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present {
		t.Fatal("interface 行在末尾时仍必须被识别")
	}
	if len(st.Peers) != 2 {
		t.Fatalf("peers: %d, want 2", len(st.Peers))
	}
	// 顺序颠倒后 peer 顺序也跟着输入：先出现的 C，后出现的 B。
	if !strings.HasPrefix(st.Peers[0].PublicKey, "CCCC") || !strings.HasPrefix(st.Peers[1].PublicKey, "BBBB") {
		t.Fatalf("peer order: %q / %q", st.Peers[0].PublicKey, st.Peers[1].PublicKey)
	}
	// 倒序不影响字段解析。
	if st.Peers[1].Endpoint != "203.0.113.9:51820" {
		t.Fatalf("peer1 endpoint: %q", st.Peers[1].Endpoint)
	}
}

// TestParseWGDumpPeerAndInterfaceOrders 覆盖 I1-⑤：4 列 interface 行与 9 列 peer 行，
// 两种先后顺序都必须解析正确。
func TestParseWGDumpPeerAndInterfaceOrders(t *testing.T) {
	ifaceLine := ifaceLegacy4("fnv-wg1", keyA)
	peerLine := peer9("fnv-wg1", keyB, "1700000000", "1024", "2048")

	for _, in := range []string{ifaceLine + peerLine, peerLine + ifaceLine} {
		st, err := ParseWGDump(in, "fnv-wg1")
		if err != nil {
			t.Fatal(err)
		}
		if !st.Present || len(st.Peers) != 1 {
			t.Fatalf("order %q: present=%v peers=%d", in, st.Present, len(st.Peers))
		}
		if st.Peers[0].RxBytes != 1024 || st.Peers[0].TxBytes != 2048 {
			t.Fatalf("order %q: peer=%+v", in, st.Peers[0])
		}
	}
}

// TestParseWGDumpInterfaceRowForms 锁定两种真实 wg 输出形态的 interface 行，
// 并锁定「只认 4/5 列，且密钥列必须是 44 字符 base64」。
func TestParseWGDumpInterfaceRowForms(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		iface   string
		present bool
	}{
		{"4 列 per-iface（priv pub port fwmark）", keyA + "\t" + keyB + "\t51820\toff\n", "fnv-wg1", true},
		{"4 列但密钥被截断", "AAAA=\tBBBB=\t51820\toff\n", "fnv-wg1", false},
		{"5 列 all-dump", "fnv-wg1\t" + keyA + "\t" + keyB + "\t51820\toff\n", "fnv-wg1", true},
		{"5 列但不是本接口", "fnv-wg7\t" + keyA + "\t" + keyB + "\t51820\toff\n", "fnv-wg1", false},
		{"5 列但密钥被截断", "fnv-wg1\tAAAA=\tBBBB=\t51820\toff\n", "fnv-wg1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := ParseWGDump(tc.in, tc.iface)
			if err != nil {
				t.Fatal(err)
			}
			if st.Present != tc.present {
				t.Fatalf("present = %v, want %v (%+v)", st.Present, tc.present, st)
			}
			if len(st.Peers) != 0 {
				t.Fatalf("interface 行不得产出 peer: %+v", st.Peers)
			}
		})
	}
}

// TestParseWGDumpInterfaceRowDoesNotStoreKeyColumns 是 I1 的核心安全断言：
// interface 行的私钥/公钥列**一个字段都不许进 Status**（否则会经 API 外泄）。
func TestParseWGDumpInterfaceRowDoesNotStoreKeyColumns(t *testing.T) {
	in := "fnv-wg1\t" + keyA + "\t" + keyB + "\t51820\toff\n"
	st, err := ParseWGDump(in, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present {
		t.Fatal("valid 5 列 interface 行必须被认作存在")
	}
	if len(st.Peers) != 0 {
		t.Fatalf("interface 行不得产出 peer: %+v", st.Peers)
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	// 私钥（keyA）与公钥（keyB）都不许出现在 Status 的任何可序列化字段里。
	if strings.Contains(string(b), keyA) || strings.Contains(string(b), keyB) {
		t.Fatalf("interface 行的密钥列泄漏进了 Status: %s", b)
	}
}

// TestParseWGDumpNonePlaceholders 锁定 `(none)` 必须映射成空值，而不是字面量。
func TestParseWGDumpNonePlaceholders(t *testing.T) {
	in := "fnv-wg1\t" + keyA + "\t51820\toff\n" +
		"fnv-wg1\t" + keyB + "\t(none)\t(none)\t(none)\t0\t0\t0\t(none)\n" +
		"fnv-wg1\t" + keyC + "\t(none)\t1.2.3.4:51820\t10.181.0.2/32, 10.181.0.9/32\t3\t7\t9\toff\n"
	st, err := ParseWGDump(in, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Peers) != 2 {
		t.Fatalf("peers: %d", len(st.Peers))
	}
	p := st.Peers[0]
	if p.Endpoint != "" {
		t.Fatalf("endpoint must be empty, got %q", p.Endpoint)
	}
	if len(p.AllowedIPs) != 0 {
		t.Fatalf("allowed-ips must be empty, got %v", p.AllowedIPs)
	}
	for _, f := range append([]string{p.PublicKey, p.Endpoint}, p.AllowedIPs...) {
		if f == "(none)" {
			t.Fatalf("placeholder leaked into struct: %+v", p)
		}
	}
	if got := st.Peers[1].AllowedIPs; len(got) != 2 || got[0] != "10.181.0.2/32" || got[1] != "10.181.0.9/32" {
		t.Fatalf("allowed-ips split: %v", got)
	}
}

// TestParseWGDumpZeroHandshakeIsZeroValue 锁定时间戳 0 → 零值 time.Time（不是 1970 年）。
func TestParseWGDumpZeroHandshakeIsZeroValue(t *testing.T) {
	in := "fnv-wg1\t" + keyA + "\t51820\toff\n" +
		peer9("fnv-wg1", keyB, "0", "0", "0") +
		peer9("fnv-wg1", keyC, "-5", "0", "0") +
		peer9("fnv-wg1", strings.Repeat("D", 43)+"=", "abc", "0", "0") // handshake 非数字 → 整行跳过
	st, err := ParseWGDump(in, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Peers) != 2 {
		t.Fatalf("peers: %d, want 2（abc 那行必须整行跳过）", len(st.Peers))
	}
	for i, p := range st.Peers {
		if !p.LatestHandshake.IsZero() {
			t.Fatalf("peer %d handshake = %v, want zero value", i, p.LatestHandshake)
		}
	}
	if st.Peers[0].LatestHandshake.Year() == 1970 {
		t.Fatal("zero handshake must not become 1970")
	}
}

// TestParseWGDumpMalformedRowsAreSkipped 锁定「一行字段数不对/内容垃圾不得让整份解析失败」。
func TestParseWGDumpMalformedRowsAreSkipped(t *testing.T) {
	hdr := ifaceLegacy4("fnv-wg1", keyA)

	cases := []struct {
		name        string
		in          string
		wantPresent bool
		wantPeers   int
	}{
		{"只有空白", "  \n\t\t\n\r\n", false, 0},
		{"接口行字段不足", "fnv-wg1\tK=\n", false, 0},
		{"垃圾单列", strings.Repeat("x\n", 3), false, 0},
		{"6 列一律跳过", "fnv-wg1\tK=\t51820\toff\tz\ty\n", false, 0},
		{"别的接口的 9 列 peer 行", hdr + peer9("other", keyB, "0", "0", "0"), true, 0},
		{"peer 行 rx 垃圾", hdr + peer9("fnv-wg1", keyB, "0", "x", "0"), true, 0},
		{"peer 行 tx 垃圾", hdr + peer9("fnv-wg1", keyB, "0", "0", "x"), true, 0},
		{"peer 行没有公钥", hdr + "fnv-wg1\t\t(none)\t(none)\t\t0\t0\t0\toff\n", true, 0},
		{"peer 行 10 列一律跳过", hdr + "fnv-wg1\t" + keyB + "\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\textra\n", true, 0},
		{"10 列垃圾既非 interface 也非 peer", "a\tb\tc\td\te\n", false, 0},
		{"CRLF 换行", strings.ReplaceAll(dump, "\n", "\r\n"), true, 2},
		{"混杂坏行不影响好行", "garbage\n\t\t\n" + hdr + peer9("fnv-wg1", keyB, "1", "2", "3"), true, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := ParseWGDump(tc.in, "fnv-wg1")
			if err != nil {
				t.Fatalf("malformed input must not fail the parse: %v", err)
			}
			if st.Present != tc.wantPresent {
				t.Fatalf("present = %v, want %v", st.Present, tc.wantPresent)
			}
			if len(st.Peers) != tc.wantPeers {
				t.Fatalf("peers = %d, want %d (%+v)", len(st.Peers), tc.wantPeers, st.Peers)
			}
		})
	}
}

// TestParseWGDumpRejectsForgedPeerRows 覆盖 I1-②③：伪 9 列 peer 行必须整行跳过。
func TestParseWGDumpRejectsForgedPeerRows(t *testing.T) {
	hdr := ifaceLegacy4("fnv-wg1", keyA)

	cases := []struct {
		name string
		row  string
	}{
		{"公钥不是 base64", "fnv-wg1\tshort=\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n"},
		{"公钥含非法字符", "fnv-wg1\t!!!!\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n"},
		{"公钥长度不对", "fnv-wg1\t" + strings.Repeat("A", 42) + "=\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n"},
		{"rx 为 x", "fnv-wg1\t" + keyB + "\t(none)\t(none)\t10.0.0.2/32\t0\tx\t0\toff\n"},
		{"tx 为 x", "fnv-wg1\t" + keyB + "\t(none)\t(none)\t10.0.0.2/32\t0\t0\tx\toff\n"},
		{"handshake 为 x", "fnv-wg1\t" + keyB + "\t(none)\t(none)\t10.0.0.2/32\tx\t0\t0\toff\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := ParseWGDump(hdr+tc.row, "fnv-wg1")
			if err != nil {
				t.Fatal(err)
			}
			if len(st.Peers) != 0 {
				t.Fatalf("forged peer row must be dropped, got %+v", st.Peers)
			}
		})
	}
}

// TestParseWGDumpRejectsJunkIfaceRows 覆盖 I2：4 列垃圾行不得被判成「存在」。
func TestParseWGDumpRejectsJunkIfaceRows(t *testing.T) {
	cases := []string{
		"a\tb\tc\td\n",              // 纯垃圾（I2 必测）
		"fnv-wg1\tb\tc\td\n",        // 端口不是数字
		"fnv-wg1\tK=\t51820\tz\n",   // fwmark 非法
		"fnv-wg1\tK=\t99999\toff\n", // 端口越界
		"fnv-wg1\tK=\t51820\n",      // 3 列
	}
	for _, in := range cases {
		st, err := ParseWGDump(in, "fnv-wg1")
		if err != nil {
			t.Fatal(err)
		}
		if st.Present {
			t.Fatalf("%q must not be treated as an existing interface", in)
		}
	}
}

// TestParseWGDumpPeerRowWithoutIfacePrefix 覆盖 `wg show <iface> dump` 的 8 列 peer 行：
// 命令本身已按接口限定作用域，行里没有 iface 前缀，但 peer 字段齐全。
func TestParseWGDumpPeerRowWithoutIfacePrefix(t *testing.T) {
	in := keyA + "\t" + keyB + "\t51820\toff\n" + peer8(keyC, "1700000000", "1024", "2048")
	st, err := ParseWGDump(in, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || len(st.Peers) != 1 {
		t.Fatalf("8 列 peer 行: %+v", st)
	}
	if st.Peers[0].RxBytes != 1024 || st.Peers[0].TxBytes != 2048 {
		t.Fatalf("peer: %+v", st.Peers[0])
	}
	if st.Peers[0].LatestHandshake.Unix() != 1700000000 {
		t.Fatalf("handshake: %v", st.Peers[0].LatestHandshake)
	}
}

// TestStatusCollectedAtIsSet 确保 Status 的 CollectedAt 是真实时间，而不是 time.Time{}。
func TestStatusCollectedAtIsSet(t *testing.T) {
	st, err := ParseWGDump(dump, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if st.CollectedAt.IsZero() {
		t.Fatal("CollectedAt must be set")
	}
	if d := time.Since(st.CollectedAt); d < 0 || d > time.Minute {
		t.Fatalf("CollectedAt looks wrong: %v", st.CollectedAt)
	}
	if st.Unobserved {
		t.Fatal("a successfully parsed dump is observed")
	}
}
