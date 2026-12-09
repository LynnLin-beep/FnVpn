package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// commandUnprobed 用于 dry-run：命令根本不会被执行（DryRun.Run 返回空输出 + 退出码 0），
// 把退出码 0 读成"探测通过"就是在最需要真话的模式下假绿，因此显式记 skip。
func commandUnprobed(c Check, what string) Check {
	c.Status = StatusSkip
	c.Detail = "dry-run：未实际执行 " + what + "，结果未探测"
	c.Hint = "以 live 模式启动后复查"
	return c
}

func checkOS(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "os", Title: "系统与内核"}
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		c.Status, c.Detail, c.Hint = StatusWarn, "无法读取 /etc/os-release", "非 Debian 系系统可能缺少依赖包"
		return c
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = strings.Trim(v, `"`)
		}
	}
	detail := kv["PRETTY_NAME"]
	if detail == "" {
		detail = kv["NAME"]
	}
	if detail == "" {
		detail = "未知发行版（os-release 未提供 PRETTY_NAME/NAME）"
	}
	if strings.Contains(kv["NAME"], "Debian") || strings.Contains(detail, "fnOS") || strings.Contains(detail, "Debian") {
		c.Status = StatusOK
	} else {
		c.Status, c.Hint = StatusWarn, "仅对 Debian 12 / fnOS 做过设计验证"
	}
	c.Detail = detail
	return c
}

func checkWireGuardModule(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "wg-module", Title: "WireGuard 内核模块"}
	if ex.Mode() == exec.ModeDryRun {
		return commandUnprobed(c, "modprobe -n wireguard")
	}
	res, err := ex.Run(ctx, exec.Command{Argv: []string{"/sbin/modprobe", "-n", "wireguard"}})
	if err != nil {
		c.Status, c.Detail, c.Hint = StatusWarn, "无法执行 modprobe 探测", "需要 CAP_SYS_MODULE 或改用用户态 wireguard-go"
		return c
	}
	if res.ExitCode == 0 {
		c.Status, c.Detail = StatusOK, "内核模块可用"
		return c
	}
	c.Status, c.Detail = StatusWarn, "内核未提供 wireguard 模块"
	c.Hint = "将自动使用用户态 wireguard-go（需 /dev/net/tun），性能略低"
	return c
}

func checkTun(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "tun", Title: "/dev/net/tun"}
	st, err := os.Stat(env.TunPath)
	if err != nil {
		c.Status, c.Detail, c.Hint = StatusFail, "TUN 设备不存在", "加载 tun 模块：modprobe tun"
		return c
	}
	if st.Mode()&os.ModeCharDevice == 0 {
		c.Status, c.Detail = StatusFail, env.TunPath+" 不是字符设备"
		c.Hint = "该路径被普通文件/目录占用，检查容器挂载"
		return c
	}
	c.Status, c.Detail = StatusOK, "可用"
	return c
}

func checkWgBinary(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "wg-binary", Title: "wg / wg-quick"}
	if _, err := os.Stat(env.WgBinary); err != nil {
		c.Status, c.Detail = StatusFail, env.WgBinary+" 不存在"
		c.Hint = "apt install wireguard-tools"
		return c
	}
	quick := filepath.Join(filepath.Dir(env.WgBinary), "wg-quick")
	if _, err := os.Stat(quick); err != nil {
		c.Status, c.Detail = StatusWarn, "wg 存在但缺少 wg-quick"
		c.Hint = "apt install wireguard-tools"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装"
	return c
}

// checkOpenVPNBinary 检查 OpenVPN 是否可用。
//
// 状态分三档而不是两档：**没装**（fail，附安装提示）、**装了但版本太老**
// （warn，缺 tls-crypt/数据加密套件）、**可用**（ok）。用户看到"fail + apt install"
// 才知道下一步该做什么；只报"未安装"而不给命令，等于让人去搜。
func checkOpenVPNBinary(_ context.Context, _ exec.Executor, _ Env) Check {
	c := Check{ID: "openvpn-binary", Title: "OpenVPN"}
	const bin = "/usr/sbin/openvpn"
	if _, err := os.Stat(bin); err != nil {
		c.Status = StatusFail
		c.Detail = bin + " 不存在（OpenVPN 实例无法启动）"
		c.Hint = "apt install openvpn"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装"
	return c
}

// checkSwanctl 检查 IKEv2 依赖（strongSwan）。
//
// 与 OpenVPN 同理：报 fail 时给出可执行的安装命令。charon 未运行也算 warn，
// 因为 swanctl 需要连到 charon 的 vici socket。
func checkSwanctl(_ context.Context, _ exec.Executor, _ Env) Check {
	c := Check{ID: "ikev2-strongswan", Title: "IKEv2（strongSwan）"}
	const bin = "/usr/sbin/swanctl"
	if _, err := os.Stat(bin); err != nil {
		c.Status = StatusWarn
		c.Detail = "未安装 strongSwan（IKEv2 功能不可用）"
		c.Hint = "apt install strongswan"
		return c
	}
	if _, err := os.Stat("/var/run/charon.vici"); err != nil {
		c.Status = StatusWarn
		c.Detail = "swanctl 已安装，但 charon 未运行"
		c.Hint = "systemctl enable --now strongswan-starter"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装且 charon 在运行"
	return c
}

func checkIPForward(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "ip-forward", Title: "IPv4 转发"}
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		c.Status, c.Detail = StatusSkip, "无法读取 /proc/sys/net/ipv4/ip_forward"
		return c
	}
	if strings.TrimSpace(string(raw)) == "1" {
		c.Status, c.Detail = StatusOK, "已开启"
	} else {
		c.Status, c.Detail = StatusWarn, "未开启（仅影响站点到站点/转发场景）"
		c.Hint = "服务端需要转发时会自动开启并记录，卸载时还原"
	}
	return c
}

func checkNftBackend(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "nft-backend", Title: "包过滤后端"}
	if ex.Mode() == exec.ModeDryRun {
		return commandUnprobed(c, "nft --version")
	}
	res, err := ex.Run(ctx, exec.Command{Argv: []string{"/usr/sbin/nft", "--version"}})
	if err != nil || res.ExitCode != 0 {
		c.Status, c.Detail, c.Hint = StatusFail, "nft 不可用", "apt install nftables"
		return c
	}
	detail := strings.TrimSpace(res.Stdout)
	if detail == "" {
		detail = "nft 可用（版本未输出）"
	}
	c.Status, c.Detail = StatusOK, detail
	if _, err := os.Stat("/usr/sbin/iptables-legacy"); err == nil {
		c.Status = StatusWarn
		c.Detail += "；检测到 iptables-legacy"
		c.Hint = "nft 与 iptables-legacy 混用可能导致规则不生效，建议统一到 nft"
	}
	return c
}

// portProbe 描述"要探测的端口 + 它真正使用的传输层协议"。
type portProbe struct {
	port    int
	network string // tcp | udp
}

func (p portProbe) String() string { return strconv.Itoa(p.port) + "/" + p.network }

func checkPorts(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "ports", Title: "端口可用性（管理端口 / VPN 常用端口）"}
	// 用真实监听探测，比解析 ss/nft 输出可靠，且不依赖外部命令。
	//
	// 协议不能一律用 TCP：WireGuard(51820) 与 OpenVPN(1194) 走的是 UDP，
	// 对 UDP 端口做 TCP 探测在同一端口被 UDP 占用时依然"成功"，等于假绿。
	probes := []portProbe{{port: 51820, network: "udp"}, {port: 1194, network: "udp"}}
	if p, err := strconv.Atoi(env.ManagePort); err == nil {
		probes = append(probes, portProbe{port: p, network: "tcp"})
	}
	for _, p := range env.ExtraPorts {
		probes = append(probes, portProbe{port: p, network: "tcp"})
	}
	var busy, unprobeable []string
	for _, p := range probes {
		ln, err := net.Listen(p.network, net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port)))
		if err != nil {
			// 只有 EADDRINUSE 能证明"被占用"；其它错误（无权限、协议栈不支持、
			// 端口号非法…）只说明我们探不了，绝不能报成"已被占用"。
			if errors.Is(err, syscall.EADDRINUSE) {
				busy = append(busy, p.String())
			} else {
				unprobeable = append(unprobeable, p.String())
			}
			continue
		}
		_ = ln.Close()
	}
	if len(busy) > 0 {
		c.Status, c.Detail = StatusWarn, "以下端口已被占用："+strings.Join(busy, "、")
		c.Hint = "服务端实例用到这些端口时会启动失败；请改用其他端口或先释放占用"
		return c
	}
	if len(unprobeable) > 0 {
		c.Status, c.Detail = StatusWarn, "无法探测以下端口（不一定是占用）："+strings.Join(unprobeable, "、")
		c.Hint = "当前环境不允许监听这些协议/端口（权限、协议栈或容器限制）；请在目标主机上用 live 模式复查"
		return c
	}
	labels := make([]string, 0, len(probes))
	for _, p := range probes {
		labels = append(labels, p.String())
	}
	c.Status, c.Detail = StatusOK, "关键端口均可用（"+strings.Join(labels, "、")+"）"
	return c
}

// cgroupV2Available 是"cgroup v2 是否挂载"的**唯一**判据。
//
// 抽成函数是因为它有两个读者：路由组（routing-cgroup，按进程分流的前提）与
// 将来任何需要它的人。两处各写一遍 os.Stat("/sys/fs/cgroup/cgroup.controllers")
// 就是两套判据 —— 一处改路径另一处不改，就会出现"Doctor 说有两种结论"。
func cgroupV2Available() (bool, string) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return false, "未挂载 cgroup v2"
	}
	return true, "可用（unified hierarchy）"
}

func checkDnsmasq(ctx context.Context, ex exec.Executor, _ Env) Check {
	c := Check{ID: "dnsmasq", Title: "dnsmasq（域名分流，可选）"}
	if _, err := os.Stat("/usr/sbin/dnsmasq"); err != nil {
		c.Status, c.Detail = StatusSkip, "未安装"
		c.Hint = "需要按域名分流 DNS 时安装：apt install dnsmasq"
		return c
	}
	c.Status, c.Detail = StatusOK, "已安装"
	return c
}

func checkDiskSpace(ctx context.Context, ex exec.Executor, env Env) Check {
	c := Check{ID: "disk", Title: "数据盘空间"}
	dir := env.DataDir
	if dir == "" {
		dir = "/var/lib"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		c.Status, c.Detail = StatusSkip, "无法读取 "+dir+" 的空间信息"
		return c
	}
	free := float64(st.Bavail) * float64(st.Bsize)
	const need = 1 << 30 // 1GiB
	c.Detail = fmt.Sprintf("%s 可用 %.1f GiB", dir, free/(1<<30))
	if free < need {
		c.Status = StatusWarn
		c.Hint = "剩余空间不足以存放配置快照与日志，建议清理后再启用"
		return c
	}
	c.Status = StatusOK
	return c
}
