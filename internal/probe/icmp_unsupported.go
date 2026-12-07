//go:build !linux

package probe

// openICMPSocket 在非 Linux 平台上不存在：raw ICMP socket、SO_BINDTODEVICE、SO_MARK
// 都是 Linux 语义（本项目只跑 fnOS/Linux）。交叉编译要能 `go build`，但探测必须诚实报
// "不支持"，不能悄悄退化成"不绑接口/不打 mark"的假探测。
func openICMPSocket() (icmpSocket, error) {
	return nil, ErrUnsupportedPlatform
}
