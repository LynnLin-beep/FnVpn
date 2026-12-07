package exec

import (
	"fmt"
	"path/filepath"
	"strings"
)

// allowedBins 是 Argv[0] 的绝对路径白名单。
//
// 只允许这些二进制，是因为它们是本项目的全部外部依赖：WireGuard / IPsec / 防火墙 /
// 路由 / DNS / 内核模块。不在表内的路径一律拒绝——包括系统里其它同样"看起来无害"的工具。
var allowedBins = map[string]bool{
	"/usr/bin/ip":         true,
	"/sbin/ip":            true,
	"/usr/sbin/ip":        true,
	"/usr/bin/nft":        true,
	"/usr/sbin/nft":       true,
	"/usr/bin/wg":         true,
	"/usr/bin/wg-quick":   true,
	"/usr/bin/openvpn":    true,
	"/usr/sbin/openvpn":   true,
	"/usr/sbin/swanctl":   true,
	"/usr/sbin/ipsec":     true,
	"/sbin/sysctl":        true,
	"/usr/sbin/sysctl":    true,
	"/sbin/modprobe":      true,
	"/usr/sbin/modprobe":  true,
	"/usr/sbin/dnsmasq":   true,
	"/usr/bin/resolvectl": true,
	"/usr/bin/kill":       true,
}

// shellLike 一律拒绝，即便路径伪装（如 /usr/bin/../bin/sh 这类穿越写法）。
var shellLike = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "python": true,
	"python3": true, "perl": true, "ruby": true, "env": true, "xargs": true,
}

// shellMeta 是参数里绝不允许出现的字符集合。
//
// 我们从不经过 shell，理论上这些字符不会被执行；但仍然拒绝，因为：
//  1. 任何出现在参数里的 shell 元字符都说明调用方在"拼命令"，是设计错误的信号；
//  2. 后续若有任何环节（日志、脚本、人肉复制）把它当 shell 用，就是注入面。
//
// 这个校验"看起来无害"也照样拒绝——宁可在开发期炸，也不要在生产期被利用。
const shellMeta = ";&|`$()<>\n\r\x00"

// checkAllowed 校验 argv：非空、绝对路径、在白名单、非 shell、无 shell 元字符。
func checkAllowed(argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return fmt.Errorf("%w: empty argv", ErrNotAllowed)
	}
	base := filepath.Base(argv[0])
	if shellLike[base] {
		return fmt.Errorf("%w: shell-like binary %q", ErrNotAllowed, base)
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("%w: relative path %q", ErrNotAllowed, argv[0])
	}
	if !allowedBins[argv[0]] {
		return fmt.Errorf("%w: %q not in allowlist", ErrNotAllowed, argv[0])
	}
	for _, a := range argv {
		if strings.ContainsAny(a, shellMeta) {
			return fmt.Errorf("%w: shell metacharacter in argument %q", ErrNotAllowed, a)
		}
	}
	return nil
}
