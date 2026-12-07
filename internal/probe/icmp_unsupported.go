//go:build !linux

package probe

import "context"

// icmpProber 在非 Linux 平台上不存在：raw ICMP socket + SO_BINDTODEVICE 都是 Linux 语义
// （本项目只在 fnOS/Linux 上运行）。非 Linux 构建必须仍然能 `go build`（交叉检查/CI），
// 但探测会诚实地报"不支持"，而不是假装探测成功。
type icmpProber struct{}

func newICMPProber() Prober { return icmpProber{} }

var _ Prober = icmpProber{}

func (icmpProber) Probe(_ context.Context, _ Target, _ Bind) (Result, error) {
	return Result{Err: "ICMP_UNSUPPORTED: only linux is supported"}, nil
}
