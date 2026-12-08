package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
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

// replyOf 把一条请求翻成**合法回包**：type=0、code=0，保留 id/seq，重算校验和。
func replyOf(req []byte) []byte {
	pkt := append([]byte(nil), req...)
	pkt[0], pkt[1] = 0, 0
	binary.BigEndian.PutUint16(pkt[2:], 0)
	binary.BigEndian.PutUint16(pkt[2:], Checksum(pkt))
	return pkt
}

func TestParseEchoReply(t *testing.T) {
	req := BuildEcho(0x1234, 7, []byte("x"))
	pkt := replyOf(req)
	// 带 IPv4 头（IHL=5）的形态：不同 socket 路径读回来的形态不同，两种都要认。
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
	// code 必须为 0（C2/M1）：type=0 但 code!=0 不是标准 echo reply。
	badCode := append([]byte(nil), pkt...)
	badCode[1] = 1
	binary.BigEndian.PutUint16(badCode[2:], 0)
	binary.BigEndian.PutUint16(badCode[2:], Checksum(badCode))
	if ParseEchoReply(badCode, 0x1234, 7) {
		t.Fatal("code != 0 must not parse")
	}
	// 8 字节是 ICMP 头的最小合法长度（payload 可以为空），所以它**能**解析；
	// 真正截断（< 8）才算畸形。
	if !ParseEchoReply(pkt[:8], 0x1234, 7) {
		t.Fatal("8-byte ICMP header is minimal but legal: must parse")
	}
	if ParseEchoReply(pkt[:7], 0x1234, 7) {
		t.Fatal("truncated (< 8 bytes) must not parse")
	}
	// 我们自己的 echo request（type=8）绝不能被当成回包：否则探测恒真。
	if ParseEchoReply(req, 0x1234, 7) {
		t.Fatal("echo request (type 8) must not be treated as a reply")
	}
	// IPv4 头里 IHL 越界（0x44 = IHL 4 < 5）必须拒绝，不能越界切。
	bad := append([]byte{0x44, 0, 0, 0}, pkt...)
	if ParseEchoReply(bad, 0x1234, 7) {
		t.Fatalf("bogus IHL must not parse: %#v", bad[:8])
	}
}

// ---------- 注入的 socket 接口（C1/C2 的可测性落点） ----------

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type frame struct {
	mutate func(req []byte) []byte // nil = 直接用请求的 id/seq 造回包
	src    netip.Addr
	err    error
}

type fakeSock struct {
	applyErr  error
	applied   []netctl.SocketOptions
	sendErr   error
	sent      [][]byte
	frames    []frame
	idx       int
	closed    bool
	deadlines []time.Time
}

func (s *fakeSock) Apply(o netctl.SocketOptions) error {
	if s.applyErr != nil {
		return s.applyErr
	}
	s.applied = append(s.applied, o)
	return nil
}

func (s *fakeSock) Send(pkt []byte, _ netip.Addr) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.sent = append(s.sent, append([]byte(nil), pkt...))
	return nil
}

func (s *fakeSock) Recv(buf []byte) (int, netip.Addr, error) {
	if s.idx >= len(s.frames) {
		return 0, netip.Addr{}, timeoutErr{} // 没有更多帧：到点
	}
	f := s.frames[s.idx]
	s.idx++
	if f.err != nil {
		return 0, netip.Addr{}, f.err
	}
	if len(s.sent) == 0 {
		return 0, netip.Addr{}, errors.New("no request sent")
	}
	pkt := replyOf(s.sent[len(s.sent)-1])
	if f.mutate != nil {
		pkt = f.mutate(pkt)
	}
	return copy(buf, pkt), f.src, nil
}

func (s *fakeSock) SetDeadline(t time.Time) error {
	s.deadlines = append(s.deadlines, t)
	return nil
}

func (s *fakeSock) Close() error {
	s.closed = true
	return nil
}

var _ icmpSocket = (*fakeSock)(nil)

// tickClock 是注入时钟：每读一次前进固定步长（让 RTT 断言确定）。
func tickClock(start time.Time, step time.Duration) func() time.Time {
	cur := start
	return func() time.Time {
		now := cur
		cur = cur.Add(step)
		return now
	}
}

var probeTarget = netip.MustParseAddr("1.1.1.1")

func probeWith(t *testing.T, sock *fakeSock, bind Bind) (Result, error) {
	t.Helper()
	p := newICMPProber(func() (icmpSocket, error) { return sock, nil }, tickClock(time.Unix(1700000000, 0), time.Millisecond))
	return p.Probe(context.Background(), Target{Addr: probeTarget}, bind)
}

// C1①：探测 socket 上真的设了 SO_BINDTODEVICE + SO_MARK（值为该隧道的 0x560N）。
func TestICMPProbeSetsBindAndMark(t *testing.T) {
	sock := &fakeSock{frames: []frame{{src: probeTarget}}}
	res, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("res=%+v", res)
	}
	if len(sock.applied) != 1 || sock.applied[0] != (netctl.SocketOptions{BindToDevice: "fnv-wg1", Mark: 0x5601}) {
		t.Fatalf("socket options not applied: %+v", sock.applied)
	}
	if len(sock.sent) != 1 {
		t.Fatalf("sent %d packets", len(sock.sent))
	}
	if sock.sent[0][0] != 8 || Checksum(sock.sent[0]) != 0 {
		t.Fatalf("request must be a well-formed echo request: %x", sock.sent[0])
	}
	if len(sock.deadlines) != 1 || !sock.closed {
		t.Fatalf("deadline=%v closed=%v", sock.deadlines, sock.closed)
	}
}

// C1②：mark=0 必须返回 ErrProbeMarkUnset（Go error），且**不建 socket、不发包**。
func TestICMPProbeRequiresMark(t *testing.T) {
	sock := &fakeSock{frames: []frame{{src: probeTarget}}}
	opened := 0
	p := newICMPProber(func() (icmpSocket, error) { opened++; return sock, nil },
		tickClock(time.Unix(1700000000, 0), time.Millisecond))
	res, err := p.Probe(context.Background(), Target{Addr: probeTarget}, Bind{Device: "fnv-wg1"})
	if !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset, got %v (res=%+v)", err, res)
	}
	// mark=0 是**输入就不成立**，必须在 open() 之前拒绝：raw ICMP socket 需要 CAP_NET_RAW，
	// 先建 socket 再判 mark 会让"没有 mark"这个纯逻辑错误在无特权环境下变成另一种错误
	// （建 socket 失败），排障时分不清是哪一处。
	if opened != 0 {
		t.Fatalf("must not open a socket without a mark, open() called %d times", opened)
	}
	if len(sock.applied) != 0 || len(sock.sent) != 0 {
		t.Fatalf("must not touch the socket: applied=%v sent=%d", sock.applied, len(sock.sent))
	}
}

// 权限缺失（SO_BINDTODEVICE 的 EPERM/EACCES）是"我们没法测"，必须能进 IsFatal。
//
// 为什么这是一条**安全**断言而不是洁癖：上层（routing.Engine）把 IsFatal 之外的探测
// 错误一律算作"这条隧道出不去"。一次权限/环境问题若被那样折算，就会全 down →
// on_all_down=block → 整机断网。这类错误必须能被单独识别出来。
func TestICMPProbeBindPermissionIsFatal(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EACCES} {
		// 与 netctl.applySocketOptions 的真实包装同形（bind 分支用 %w 保留 errno 链）。
		sock := &fakeSock{applyErr: fmt.Errorf("netctl: SO_BINDTODEVICE fnv-wg1: %w", errno)}
		res, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601})
		if err == nil {
			t.Fatalf("%v: bind failure must be reported as a Go error, got res=%+v", errno, res)
		}
		if !IsFatal(err) {
			t.Fatalf("%v: permission error must be fatal (else it becomes 'tunnel down'): %v", errno, err)
		}
		// 与"mark 没设上"区分开：前者的处置是补权限，后者是探测配置/内核问题。
		if errors.Is(err, ErrProbeMarkUnset) {
			t.Fatalf("%v: bind permission error must not be reported as ErrProbeMarkUnset: %v", errno, err)
		}
		if len(sock.sent) != 0 {
			t.Fatalf("%v: must not send when the socket is not bound", errno)
		}
	}
}

// IsFatal 的判据表（含"不是 fatal"的反例：所有真实拨号失败都必须让故障切换照常触发）。
func TestIsFatalCoversPermissionErrors(t *testing.T) {
	fatal := []error{
		syscall.EPERM,
		syscall.EACCES,
		&net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EPERM}},
		fmt.Errorf("netctl: SO_MARK: %w", syscall.EACCES),
		ErrProbeMarkUnset,
		ErrUnsupportedPlatform,
		context.Canceled,
		context.DeadlineExceeded,
	}
	for _, err := range fatal {
		if !IsFatal(err) {
			t.Fatalf("%v must be fatal", err)
		}
	}
	notFatal := []error{
		nil,
		errors.New("no route to host"),
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH},
		timeoutErr{}, // 超时是"这条隧道此刻出不去"，必须照常进失败阈值
	}
	for _, err := range notFatal {
		if IsFatal(err) {
			t.Fatalf("%v must NOT be fatal", err)
		}
	}
}

// C1：Apply 失败（例如 setsockopt 权限不足 / 读回不一致）必须原样上报，不许静默继续。
func TestICMPProbePropagatesMarkerError(t *testing.T) {
	sock := &fakeSock{applyErr: netctl.ErrProbeMarkUnset, frames: []frame{{src: probeTarget}}}
	if _, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601}); !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset, got %v", err)
	}
	if len(sock.sent) != 0 {
		t.Fatal("must not send when the mark is not applied")
	}
}

// C2：每一次探测的 id/seq 都必须不同（≥2 隧道并行时，别的隧道的回包不能撞上）。
func TestICMPProbeUsesUniqueIDAndSeq(t *testing.T) {
	sock := &fakeSock{frames: []frame{{src: probeTarget}, {src: probeTarget}}}
	if _, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601}); err != nil {
		t.Fatal(err)
	}
	if _, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601}); err != nil {
		t.Fatal(err)
	}
	if len(sock.sent) != 2 {
		t.Fatalf("sent %d", len(sock.sent))
	}
	a, b := sock.sent[0], sock.sent[1]
	if bytes.Equal(a, b) {
		t.Fatal("two probes must not share id/seq")
	}
	if binary.BigEndian.Uint16(a[4:]) == binary.BigEndian.Uint16(b[4:]) {
		t.Fatal("identifier must differ between probes")
	}
	// id 不能用 pid：并发/多实例会撞。
	if binary.BigEndian.Uint16(a[4:]) == uint16(os.Getpid()&0xffff) &&
		binary.BigEndian.Uint16(b[4:]) == uint16(os.Getpid()&0xffff) {
		t.Fatal("identifier must not be the process id")
	}
}

// C2：伪造/串线的回包一律不算成功，必须继续等（直到超时）。
func TestICMPProbeRejectsForgedReplies(t *testing.T) {
	other := netip.MustParseAddr("9.9.9.9")
	cases := []struct {
		name string
		f    frame
	}{
		{"seq 不符", frame{src: probeTarget, mutate: func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[6:], binary.BigEndian.Uint16(b[6:])+1)
			binary.BigEndian.PutUint16(b[2:], 0)
			binary.BigEndian.PutUint16(b[2:], Checksum(b))
			return b
		}}},
		{"id 不符", frame{src: probeTarget, mutate: func(b []byte) []byte {
			binary.BigEndian.PutUint16(b[4:], binary.BigEndian.Uint16(b[4:])^0xffff)
			binary.BigEndian.PutUint16(b[2:], 0)
			binary.BigEndian.PutUint16(b[2:], Checksum(b))
			return b
		}}},
		{"code != 0", frame{src: probeTarget, mutate: func(b []byte) []byte {
			b[1] = 1
			binary.BigEndian.PutUint16(b[2:], 0)
			binary.BigEndian.PutUint16(b[2:], Checksum(b))
			return b
		}}},
		{"type 是 request", frame{src: probeTarget, mutate: func(b []byte) []byte {
			b[0] = 8
			binary.BigEndian.PutUint16(b[2:], 0)
			binary.BigEndian.PutUint16(b[2:], Checksum(b))
			return b
		}}},
		{"源地址不符（别的隧道）", frame{src: other}},
		{"截断", frame{src: probeTarget, mutate: func(b []byte) []byte { return b[:7] }}},
	}
	for _, c := range cases {
		sock := &fakeSock{frames: []frame{c.f}}
		res, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if res.OK {
			t.Fatalf("%s must not be accepted as success", c.name)
		}
		if !strings.HasPrefix(res.Err, "timeout") {
			t.Fatalf("%s: want timeout, got %q", c.name, res.Err)
		}
	}
}

// C2：坏包在前、真包在后 ⇒ 必须继续等并最终成功（证明"丢弃继续等"而不是"见到包就判"）。
func TestICMPProbeSkipsBadFrameThenSucceeds(t *testing.T) {
	other := netip.MustParseAddr("9.9.9.9")
	sock := &fakeSock{frames: []frame{{src: other}, {src: probeTarget}}}
	res, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK {
		t.Fatalf("res=%+v", res)
	}
	if sock.idx != 2 {
		t.Fatalf("must consume both frames, got %d", sock.idx)
	}
	if res.RTT <= 0 {
		t.Fatalf("rtt=%v", res.RTT)
	}
}

// 建 socket 失败（无 CAP_NET_RAW / 平台不支持）是"观测结果"，不是 Go error。
func TestICMPProbeSocketOpenFailure(t *testing.T) {
	p := newICMPProber(func() (icmpSocket, error) { return nil, netctl.ErrUnsupportedPlatform }, nil)
	res, err := p.Probe(context.Background(), Target{Addr: probeTarget}, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || !strings.Contains(res.Err, "ICMP_SOCKET") {
		t.Fatalf("%+v", res)
	}
}

// 发送失败同样是观测结果（带 ICMP_SEND 前缀）。
func TestICMPProbeSendFailure(t *testing.T) {
	sock := &fakeSock{sendErr: errors.New("ENETUNREACH")}
	res, err := probeWith(t, sock, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || !strings.Contains(res.Err, "ICMP_SEND") {
		t.Fatalf("%+v", res)
	}
}

// 非 IPv4 目标当场拒绝；ctx 取消如实报 canceled。
func TestICMPProbeTargetValidationAndCancel(t *testing.T) {
	p := newICMPProber(func() (icmpSocket, error) { return &fakeSock{}, nil }, nil)
	res, err := p.Probe(context.Background(), Target{Addr: netip.MustParseAddr("2001:db8::1")},
		Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil || res.OK {
		t.Fatalf("%+v %v", res, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sock := &fakeSock{frames: []frame{{src: probeTarget}}}
	p = newICMPProber(func() (icmpSocket, error) { return sock, nil }, nil)
	res, err = p.Probe(ctx, Target{Addr: probeTarget}, Bind{Device: "fnv-wg1", Mark: 0x5601})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK || res.Err != "canceled" {
		t.Fatalf("%+v", res)
	}
}
