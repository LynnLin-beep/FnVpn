package doctor

import (
	"context"
	"net/netip"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type Report struct {
	Checks      []Check   `json:"checks"`
	Overall     Status    `json:"overall"`
	GeneratedAt time.Time `json:"generated_at"`
	Simulated   bool      `json:"simulated"`
}

type Env struct {
	WgBinary   string
	TunPath    string
	ManagePort string
	DataDir    string
	ExtraPorts []int
	// LocalCIDRs 是本机 LAN 网段（settings: routing.local_cidrs）。
	//
	// 它是守卫**源维度**的前提（管理客户端从哪个网段来）。空值意味着这一维度不参与
	// 判定 —— 路由检查因此会报 warn，而不是假装"检查过了、没问题"。
	LocalCIDRs []netip.Prefix
}

func DefaultEnv() Env {
	return Env{WgBinary: "/usr/bin/wg", TunPath: "/dev/net/tun", ManagePort: "8099", DataDir: "/var/lib/fnosvpn"}
}

type checkFn func(context.Context, exec.Executor, Env) Check

// checks 顺序固定：ID 顺序即展示顺序，测试依赖其稳定性。
var checks = []checkFn{
	checkOS,
	checkWireGuardModule,
	checkTun,
	checkWgBinary,
	checkOpenVPNBinary,
	checkSwanctl,
	checkIPForward,
	checkNftBackend,
	checkPorts,
	checkDnsmasq,
	checkDiskSpace,
	// 策略路由（P2）：单独成组，回答的是"这台机器上路由能不能真的生效"。
	// cgroup v2 归在这一组（checkRoutingCgroup）：它的**唯一**用途就是按进程分流的前提。
	checkRoutingOwnTable,
	checkRoutingRules,
	checkRoutingForward,
	checkRoutingNftCheck,
	checkRoutingCgroup,
	checkRoutingLanCIDRs,
}

// overallOf 是"最差状态"聚合：任一 fail 即 fail，否则任一 warn 即 warn，其余 ok。
// 抽成函数便于单测，也保证 Run 与未来的摘要视图共用同一判据。
func overallOf(cs []Check) Status {
	overall := StatusOK
	for _, c := range cs {
		if c.Status == StatusFail {
			return StatusFail
		}
		if c.Status == StatusWarn {
			overall = StatusWarn
		}
	}
	return overall
}

func Run(ctx context.Context, ex exec.Executor, env Env) Report {
	if env.WgBinary == "" {
		env.WgBinary = "/usr/bin/wg"
	}
	if env.TunPath == "" {
		env.TunPath = "/dev/net/tun"
	}
	if env.ManagePort == "" {
		env.ManagePort = "8099"
	}
	if env.DataDir == "" {
		env.DataDir = "/var/lib/fnosvpn"
	}
	rep := Report{GeneratedAt: time.Now().UTC(), Simulated: ex.Mode() == exec.ModeDryRun}
	for _, fn := range checks {
		rep.Checks = append(rep.Checks, fn(ctx, ex, env))
	}
	rep.Overall = overallOf(rep.Checks)
	return rep
}
