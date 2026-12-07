package probe

import (
	"encoding/binary"
	"testing"
)

// 校验和必须是 internet checksum：全 0 输入得 0xffff（RFC 1071 的补码和特例）。
func TestChecksum(t *testing.T) {
	if got := Checksum(make([]byte, 20)); got != 0xffff {
		t.Fatalf("zero block: %#x", got)
	}
	// 报文自身（含校验和字段）再算一次必须为 0 —— 这是"校验和正确"的定义。
	pkt := BuildEcho(0x1234, 7, []byte("fnosvpn"))
	if Checksum(pkt) != 0 {
		t.Fatalf("packet checksum must verify: %#x", Checksum(pkt))
	}
}

// 已知向量（RFC 1071 的经典示例）：0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 → 0x220d。
// 有这一条，"校验和算法被改错但自洽"（例如高低字节反了）才会被抓住 ——
// 只靠"报文自校验为 0"是抓不住的。
func TestChecksumKnownVector(t *testing.T) {
	b := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	if got := Checksum(b); got != 0x220d {
		t.Fatalf("known vector: got %#x, want 0x220d", got)
	}
	// 奇数长度：末字节按高位补齐（0x0001 + 0xf200 → ~0xf201 = 0x0dfe）。
	if got := Checksum([]byte{0x00, 0x01, 0xf2}); got != 0x0dfe {
		t.Fatalf("odd length: got %#x, want 0x0dfe", got)
	}
}

// BuildEcho 的报文布局必须与 RFC 792 一致（type/code/checksum/id/seq/payload）。
func TestBuildEchoLayout(t *testing.T) {
	pkt := BuildEcho(0xbeef, 0x0102, []byte("abc"))
	if len(pkt) != 11 {
		t.Fatalf("len %d, want 8+3", len(pkt))
	}
	if pkt[0] != 8 || pkt[1] != 0 {
		t.Fatalf("type/code = %d/%d, want 8/0", pkt[0], pkt[1])
	}
	if binary.BigEndian.Uint16(pkt[4:]) != 0xbeef || binary.BigEndian.Uint16(pkt[6:]) != 0x0102 {
		t.Fatalf("id/seq = %#x/%#x", binary.BigEndian.Uint16(pkt[4:]), binary.BigEndian.Uint16(pkt[6:]))
	}
	if string(pkt[8:]) != "abc" {
		t.Fatalf("payload = %q", pkt[8:])
	}
}

// buildReply 构造一条**真正的** echo reply（type=0）：
// brief 里那段"直接拿 request 当 reply"的用例是自相矛盾的（type=8 ≠ 0），
// 而把 request 认成 reply 会让健康检查永远为真 —— 这里按定义构造。
func buildReply(id, seq uint16, payload []byte) []byte {
	pkt := BuildEcho(id, seq, payload)
	pkt[0] = 0 // echo reply
	binary.BigEndian.PutUint16(pkt[2:], 0)
	binary.BigEndian.PutUint16(pkt[2:], Checksum(pkt))
	return pkt
}

func TestParseEchoReply(t *testing.T) {
	pkt := buildReply(0x1234, 7, []byte("x"))
	// 带 IPv4 头（IHL=5）的形态：raw socket 与 SOCK_DGRAM 读回来的形态不同，两种都要认。
	withIP := append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2}, pkt...)
	if !ParseEchoReply(withIP, 0x1234, 7) {
		t.Fatal("valid reply must parse (with IPv4 header)")
	}
	if !ParseEchoReply(pkt, 0x1234, 7) {
		t.Fatal("valid reply must parse (bare ICMP)")
	}
	if ParseEchoReply(pkt, 0x1234, 8) {
		t.Fatal("wrong seq must not parse")
	}
	if ParseEchoReply(pkt, 0x9999, 7) {
		t.Fatal("wrong id must not parse")
	}
	// 8 字节是 ICMP 头的最小合法长度（payload 可以为空），所以它**能**解析；
	// 真正截断（< 8）才算畸形。brief 里"pkt[:8] 必须不解析"的期望与 RFC 792 冲突。
	if !ParseEchoReply(pkt[:8], 0x1234, 7) {
		t.Fatal("8-byte ICMP header is minimal but legal: must parse")
	}
	if ParseEchoReply(pkt[:7], 0x1234, 7) {
		t.Fatal("truncated (< 8 bytes) must not parse")
	}
	// 我们自己的 echo request（type=8）绝不能被当成回包：否则探测恒真。
	if ParseEchoReply(BuildEcho(0x1234, 7, nil), 0x1234, 7) {
		t.Fatal("echo request (type 8) must not be treated as a reply")
	}
	// IPv4 头里 IHL 越界（0x44 = IHL 4 < 5）必须拒绝，不能越界切。
	bad := append([]byte{0x44, 0, 0, 0}, pkt...)
	if ParseEchoReply(bad, 0x1234, 7) {
		t.Fatalf("bogus IHL must not parse: %#v", bad[:8])
	}
}
