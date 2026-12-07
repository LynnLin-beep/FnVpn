package probe

import (
	"strings"
	"testing"
	"time"
)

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

// TestParseWGDumpInterfaceRowForms 锁定两种真实 wg 输出形态的 interface 行：
//   - `wg show <iface> dump`：4 列（private-key public-key listen-port fwmark）
//   - `wg show all dump`：5 列（iface + 上面 4 列）
func TestParseWGDumpInterfaceRowForms(t *testing.T) {
	short := "AAAA=\tBBBB=\t51820\toff\n"
	st, err := ParseWGDump(short, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present || len(st.Peers) != 0 {
		t.Fatalf("4 列接口行: %+v", st)
	}

	long := "fnv-wg1\tAAAA=\tBBBB=\t51820\toff\n"
	st, err = ParseWGDump(long, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Present {
		t.Fatalf("5 列接口行: %+v", st)
	}

	other := "fnv-wg7\tAAAA=\tBBBB=\t51820\toff\n"
	st, err = ParseWGDump(other, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Present {
		t.Fatal("别的接口的 5 列行不得让本接口 Present")
	}
}

// TestParseWGDumpNonePlaceholders 锁定 `(none)` 必须映射成空值，而不是字面量。
func TestParseWGDumpNonePlaceholders(t *testing.T) {
	in := "fnv-wg1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t(none)\t(none)\t(none)\t0\t0\t0\t(none)\n" +
		"fnv-wg1\tBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t(none)\t1.2.3.4:51820\t10.181.0.2/32, 10.181.0.9/32\t3\t7\t9\toff\n"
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
	in := "fnv-wg1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\tBBBB=\t51820\toff\n" +
		"fnv-wg1\tPEER=\t(none)\t(none)\t10.181.0.3/32\t0\t0\t0\toff\n" +
		"fnv-wg1\tNEG=\t(none)\t(none)\t10.181.0.4/32\t-5\t0\t0\toff\n" +
		"fnv-wg1\tJUNK=\t(none)\t(none)\t10.181.0.5/32\tabc\t0\t0\toff\n"
	st, err := ParseWGDump(in, "fnv-wg1")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Peers) != 3 {
		t.Fatalf("peers: %d", len(st.Peers))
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
	const hdr = "fnv-wg1\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t51820\toff\n"

	cases := []struct {
		name        string
		in          string
		wantPresent bool
		wantPeers   int
	}{
		{"只有空白", "  \n\t\t\n\r\n", false, 0},
		{"接口行字段不足", "fnv-wg1\tK=\n", false, 0},
		{"垃圾单列", strings.Repeat("x\n", 3), false, 0},
		{"别的接口的 peer 行", hdr + "other\tK=\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n", true, 0},
		{"peer 行数字全是垃圾", hdr + "fnv-wg1\tK=\t(none)\t(none)\t10.0.0.2/32\tabc\tx\ty\toff\n", true, 1},
		{"peer 行没有公钥", hdr + "fnv-wg1\t\t(none)\t(none)\t\t0\t0\t0\toff\n", true, 0},
		{"peer 行多出字段（>=9 仍解析）", hdr + "fnv-wg1\tK=\t(none)\t(none)\t10.0.0.2/32\t0\t1\t2\toff\textra\tmore\n", true, 1},
		{"CRLF 换行", strings.ReplaceAll(dump, "\n", "\r\n"), true, 2},
		{"混杂坏行不影响好行", "garbage\n\t\t\n" + hdr + "fnv-wg1\tK=\t(none)\t1.2.3.4:1\t10.0.0.2/32\t1\t2\t3\toff\n", true, 1},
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

// TestParseWGDumpPeerRowWithoutIfacePrefix 覆盖 `wg show <iface> dump` 的 8 列 peer 行：
// 命令本身已按接口限定作用域，行里没有 iface 前缀，但 peer 字段齐全。
func TestParseWGDumpPeerRowWithoutIfacePrefix(t *testing.T) {
	in := "AAAA=\tBBBB=\t51820\toff\n" +
		"PEER=\t(none)\t203.0.113.9:51820\t10.181.0.2/32\t1700000000\t1024\t2048\t25\n"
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
