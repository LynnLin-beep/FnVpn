package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/netctl"
)

// isInvariantDialError 判定一个拨号错误是不是"我们没法测"。
//
// 刻意**不复用** probe.IsFatal：IsFatal 还把 ctx 取消/超时算作 fatal，而在 TCP 探测里
// "拨号超时"恰恰是最典型的"这条隧道出不去"（TCP_SYN_TIMEOUT）。整包复用会让超时被
// 当成环境问题吞掉，故障切换永远不触发 —— 那正好是本次修复要防住的另一头。
// 因此这里逐项列出真正的不变量来源，逐项都有对应处置（补能力集 / 补 mark / 换平台）。
func isInvariantDialError(err error) bool {
	return errors.Is(err, ErrProbeMarkUnset) ||
		errors.Is(err, netctl.ErrUnsupportedPlatform) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EACCES)
}

// tcpProber 用"能不能建起 TCP 连接"判定隧道是否真的能出网。
//
// 与 ICMP 相比它更接近用户实际体验（很多网络会丢 ICMP 但不丢 TCP），代价是探测目标
// 必须有一个端口。两种方法由健康策略的 method 选择，探测层两者同形。
type tcpProber struct{ d netctl.Dialer }

// NewTCP 返回 TCP 探测器（Dialer 注入 ⇒ 单测无需特权、也不发包）。
func NewTCP(d netctl.Dialer) Prober { return tcpProber{d: d} }

var _ Prober = tcpProber{}

// Probe 的失败分类（关键：不要把所有拨号错误都算"隧道不通"）：
//
//	ECONNREFUSED   → **成功**（refused(port closed)）：对端回了 RST，说明包一路到达对端、
//	                 只是端口没开。算成失败会让 method=tcp 且目标端口恰好没监听时整条隧道被判死。
//	timeout        → 失败（TCP_SYN_TIMEOUT）：没有任何回应。
//	EHOSTUNREACH / ENETUNREACH → 失败：本地就没有到目标的路径（真机最常见的原因正是
//	                 "只绑了接口、没设 SO_MARK" —— 包落到 main 表，main 表没有 fnv-* 路由）。
//	其它           → 失败（原样带上错误串）。
func (p tcpProber) Probe(ctx context.Context, t Target, b Bind) (Result, error) {
	if !t.Addr.IsValid() {
		return Result{Err: "target must be a valid IP"}, nil
	}
	if b.Mark == 0 {
		// 没有 mark ⇒ 包走 main 表 ⇒ 测的不是这条隧道（C1）。不变量违反，报错不猜。
		return Result{}, fmt.Errorf("%w: no mark for %s", ErrProbeMarkUnset, b.Device)
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	addr := net.JoinHostPort(t.Addr.String(), fmt.Sprint(port))
	start := time.Now()
	conn, err := p.d.DialContext(ctx, "tcp", addr, netctl.DialOptions{
		BindToDevice: b.Device,
		Source:       b.Source,
		Mark:         b.Mark,
	})
	if err != nil {
		// 不变量类错误（mark 没设上 / 平台不支持 / bind 与 mark 的权限不足）必须原样上抛：
		// 那是"我们没法测"，不是"隧道不通"。把它读成后者会让整张策略表因环境问题被判成
		// 全网故障（全 down → on_all_down=block → 断网）。
		if isInvariantDialError(err) {
			return Result{}, err
		}
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			return Result{OK: true, RTT: time.Since(start), Detail: "refused(port closed)"}, nil
		case isTimeout(err):
			return Result{Err: "TCP_SYN_TIMEOUT: " + err.Error()}, nil
		case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
			return Result{Err: "TCP_UNREACHABLE: " + err.Error()}, nil
		default:
			// 拨号失败**不是** Go error：它是"这条隧道此刻出不去"这个观测结果。
			return Result{OK: false, Err: err.Error()}, nil
		}
	}
	defer func() { _ = conn.Close() }()
	return Result{OK: true, RTT: time.Since(start)}, nil
}
