//go:build !linux

package netctl

import (
	"context"
	"fmt"
	"net"
	"time"
)

// LiveDialer 在非 Linux 平台上不存在：`SO_BINDTODEVICE` 与 Linux 的 `SO_MARK` 语义
// （按隧道 fwmark 选独立路由表）都是 Linux 特有。本项目生产只跑 Linux（fnOS），
// 但交叉编译必须仍然可 `go build` —— 所以这里保留同名类型，拨号时诚实报不支持，
// 而不是悄悄退化成"不绑接口、不打 mark"（那会把探测变成"本机有没有网"）。
type LiveDialer struct{ Timeout time.Duration }

var _ Dialer = LiveDialer{}

func (d LiveDialer) DialContext(_ context.Context, network, address string, _ DialOptions) (net.Conn, error) {
	return nil, fmt.Errorf("%w: tcp probe with SO_BINDTODEVICE/SO_MARK requires linux (network=%s address=%s)",
		ErrUnsupportedPlatform, network, address)
}
