package exec

import (
	"fmt"
	"path/filepath"
	"strings"
)

// nft 的三种用法（-c -f 预检 / -f 装载 / -j list 取计数器）与 ip 的
// rule/route/route get 都走这里；探测 socket（SO_BINDTODEVICE）不经 Executor。
//
// 也就是说：本白名单覆盖的是"**argv 型**副作用"，不覆盖 socket 选项 ——
// SO_BINDTODEVICE / SO_MARK 只能施加于本进程的 socket（见 internal/netctl/dial.go），
// 无法施加于子进程。这正是 spec §6.2 删除 exec.Command.BindTo 的原因：
// 想给子进程绑接口只能用 LD_PRELOAD 之类的注入，与本项目"无 shell、无注入"冲突。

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
	// pkill -F <pidfile>：长驻协议（OpenVPN/IPsec）的停止通道。用 pidfile 限定范围，
	// 不按名字匹配（那会误杀同名的其它进程）。
	"/usr/bin/pkill": true,
	// apt-get：仅用于"体检页显式点击安装依赖"这一条路径（见 api.handleInstallDeps）。
	// 参数由服务端固定（install -y <白名单包>），不接受客户端传入的包名。
	"/usr/bin/apt-get": true,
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

// baseEnv 是子进程的**完整**环境基线。命令永远不继承 fnosvpn 自身环境。
//
// 为什么不能继承：白名单里的 /usr/bin/ip 以 root 运行，一旦父环境里出现
// LD_PRELOAD=/tmp/x.so 就会加载任意代码；wg-quick / ipsec 本身是 shell 脚本，
// PATH / BASH_ENV / IFS 同样能被用来劫持。白名单只锁住了 argv[0]，锁不住环境。
var baseEnv = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"HOME=/root",
	"TMPDIR=/tmp",
	"LANG=C.UTF-8",
}

// allowedEnvKeys 是允许调用方**补充**的键名（大小写不敏感）。
//
// 注意：baseEnv 里已有的键（PATH/HOME/TMPDIR/LANG）不可被覆盖——调用方给
// PATH=/evil 不会生效，固定值优先。extra 实际只能补 LC_ALL / TZ。
var allowedEnvKeys = map[string]bool{
	"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "TZ": true,
}

// deniedEnvKeys 是显式拒绝名单（大小写不敏感）。
//
// 这些键即使将来被误加进 allowedEnvKeys，也必须先被这里拦下：它们是
// shell 脚本（wg-quick / ipsec）与动态链接器的劫持入口。
var deniedEnvKeys = map[string]bool{
	"IFS": true, "BASH_ENV": true, "ENV": true, "CDPATH": true,
	"SHELL": true, "GLOBIGNORE": true, "SSH_AUTH_SOCK": true,
}

// deniedEnvPrefixes 是前缀拒绝：动态链接器（glibc / macOS）的注入入口。
var deniedEnvPrefixes = []string{"LD_", "DYLD_"}

// buildEnv 是"最终环境"的纯函数：base 固定，extra 经白名单/拒绝名单过滤后补充。
//
// 丢弃策略（不报错，只丢弃）：
//   - 非法条目（无 '='、键为空）→ 丢弃；
//   - 键名命中 deniedEnvKeys 或 deniedEnvPrefixes → 丢弃（拒绝名单优先于白名单）；
//   - 键名不在 allowedEnvKeys → 丢弃；
//   - 键名已由 base 定义 → 丢弃（base 固定值优先，防止 PATH 被改写）。
//
// 选择静默丢弃而不是返回 error：环境是"尽力而为"的附加信息，让一条无关的
// 环境变量把整次网络变更打断没有意义。但拒绝必须发生在**写进子进程之前**。
func buildEnv(base []string, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	defined := make(map[string]bool, len(base)+len(extra))
	for _, kv := range base {
		key, val, ok := splitEnvEntry(kv)
		if !ok {
			continue
		}
		key = strings.ToUpper(key)
		defined[key] = true
		out = append(out, key+"="+val)
	}
	for _, kv := range extra {
		key, val, ok := splitEnvEntry(kv)
		if !ok {
			continue
		}
		key = strings.ToUpper(key)
		if envKeyDenied(key) || !allowedEnvKeys[key] || defined[key] {
			continue
		}
		defined[key] = true
		out = append(out, key+"="+val)
	}
	return out
}

func splitEnvEntry(kv string) (key, val string, ok bool) {
	key, val, ok = strings.Cut(kv, "=")
	if !ok || key == "" || strings.ContainsRune(val, 0) {
		return "", "", false
	}
	return key, val, true
}

func envKeyDenied(upperKey string) bool {
	if deniedEnvKeys[upperKey] {
		return true
	}
	for _, p := range deniedEnvPrefixes {
		if strings.HasPrefix(upperKey, p) {
			return true
		}
	}
	return false
}
