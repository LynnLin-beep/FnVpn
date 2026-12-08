package netctl

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RuleCounter 是一条 nft 规则的累计计数器。
//
// Comment 是「计数器 → 策略/隧道」的**唯一**映射键：我们渲染的每条规则都带 comment
// （`guard:management`、`pol:<id>:hop<N>`、`tun:<iface>`…，见 policy.render_nft.go）。
// 有了它，观测面不需要猜 handle（handle 每次重装都会变），也不需要在解析时了解规则语义。
type RuleCounter struct {
	Chain   string
	Handle  int
	Comment string
	Packets int64
	Bytes   int64
	// Present 表示这条规则**真的有 counter 语句**（I2）。
	//
	// 为什么不能只看 Packets==0：0 包数是一条真实的观测（规则命中过但为 0，或刚装载），
	// 而"渲染漏了 counter"是**我们的缺陷**。两者在数据上完全一样，只有这个布尔能把它们
	// 分开：Present=false ⇒ 观测面必须报"counter missing"，而不是显示成"流量为 0"。
	Present bool
}

// nftJSON 是 `nft -j list table inet fnosvpn` 的最小形状。
//
// 为什么只取这几个键：`-j` 的 schema 有**增加字段的历史**（metainfo 里就有
// json_schema_version）。只声明我们消费的字段，未知字段被 json 包忽略，解析才不会
// 随 nft 升版而漂移。反过来，多声明一个字段就等于给未来埋一个"字段改名即解析失败"的坑。
//
// 结构必须按 `nftables` 的**扁平数组**建模：table / chain / rule / metainfo 是同一个
// 数组里并列的元素（metainfo 的位置不保证在最前），所以每个元素都用一个可空指针字段
// 表示"它是不是这一类"，靠 nil 判定分派，而不是靠下标。
type nftJSON struct {
	Nftables []struct {
		Rule *struct {
			Family  string `json:"family"`
			Table   string `json:"table"`
			Chain   string `json:"chain"`
			Handle  int    `json:"handle"`
			Comment string `json:"comment"`
			// Expr 里 counter 是**前缀语句**：`counter meta mark set …` 渲染成
			// [{counter}, {mangle}, {return}]。这里只声明 counter，其余语句
			// （mangle/return/drop…）全被忽略 —— 我们不解释规则，只取计数。
			Expr []struct {
				Counter *struct {
					Packets int64 `json:"packets"`
					Bytes   int64 `json:"bytes"`
				} `json:"counter"`
			} `json:"expr"`
		} `json:"rule"`
	} `json:"nftables"`
}

// ParseNftJSONCounters 从 `nft -j list table inet fnosvpn` 的输出提取每条规则的计数器。
//
// 契约（硬约束 1：观测必须真采集，失败要显式）：
//   - 只返回**带 comment** 的规则：没有 comment 的条目不是我们渲染的，不纳观测面
//     （我们也不去动它）；comment 是唯一的归因键，没有键就不猜。
//   - 带 comment 但**没有 counter** 的规则返回零值计数器（而不是丢弃）：丢掉会让
//     "渲染漏了 counter"这件事在观测面彻底消失，用户分不清"规则不存在"与"没计数"。
//   - 任何畸形输入返回 error，**绝不 panic**，也绝不在失败时返回部分结果
//     （把"解析不懂"伪造成"零计数"是观测层最典型的撒谎）。
func ParseNftJSONCounters(raw []byte) ([]RuleCounter, error) {
	var doc nftJSON
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("netctl: parse nft json: %w", err)
	}
	var out []RuleCounter
	for _, item := range doc.Nftables {
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		rc := RuleCounter{
			Chain:   item.Rule.Chain,
			Handle:  item.Rule.Handle,
			Comment: item.Rule.Comment,
		}
		for _, e := range item.Rule.Expr {
			if e.Counter != nil {
				rc.Packets, rc.Bytes, rc.Present = e.Counter.Packets, e.Counter.Bytes, true
			}
		}
		out = append(out, rc)
	}
	return out, nil
}

// Counters 采集当前规则集的每条规则计数器。第二个返回值 = observed。
//
// 四种"没有数据"的情形刻意区分开（I1）：
//   - **表不存在**（rc≠0 且 stderr 命中 `No such`/`does not exist`，且不是权限类）
//     → (nil,false,nil)：首次 apply 前的正常状态，**不是错误**；
//   - **权限不足**（rc≠0 且 stderr 命中 `Permission denied`/`Operation not permitted`）
//     → (nil,false,err)：我们看不到计数器，这是一次**环境故障**，绝不能被折算成
//     "表不存在"（否则 UI 会显示"没有流量"，而真因是能力集没给）；
//   - DryRun 未注入输出（空 stdout + rc=0）→ (nil,false,nil)：我们没看，不是"零流量"；
//   - 拿到了输出但解析不了 → (nil,false,err)：显式失败，调用方必须把原因透出去。
//
// 其余非零退出码同样返回 error（fail-closed）：除了"表不存在"以外，任何失败都意味着
// 我们没能完成这次观测，不该被当成"没有计数器"。
func (l *Loader) Counters(ctx context.Context) ([]RuleCounter, bool, error) {
	argv := []string{nftBin, "-j", "list", "table", "inet", tableName}
	res, err := l.runRaw(ctx, argv, nftTimeout)
	if err != nil {
		return nil, false, fmt.Errorf("netctl: counters: %w", err)
	}
	if res.ExitCode != 0 {
		switch {
		case absentStderr(res.Stderr):
			return nil, false, nil // 表还不存在：不是错误
		case deniedStderr(res.Stderr):
			return nil, false, fmt.Errorf("netctl: counters: nft list table inet %s: 权限不足: %s",
				tableName, stderrOrNone(res.Stderr))
		default:
			return nil, false, fmt.Errorf("netctl: counters: nft list table inet %s: exit %d: stderr: %s",
				tableName, res.ExitCode, stderrOrNone(res.Stderr))
		}
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, false, nil // DryRun 未注入：未观测
	}
	got, err := ParseNftJSONCounters([]byte(res.Stdout))
	if err != nil {
		return nil, false, err
	}
	return got, true, nil
}

// MainRoute 是主表（main）里的一条路由，只用于**站点到站点**的观测（I7）。
//
// 站点网段不进任何自有路由表：它们是 `ip -4 route replace <cidr> dev fnv-*` 铺在 main 里的。
// 因此"远端网段到底有没有被指向隧道"只能从 main 表观测 —— 只看自有表 1001.. 会得到
// "站点路由不存在"的假象。
type MainRoute struct {
	Dst   string // "default" 或前缀
	Dev   string
	Table int
}

// MainRoutes 采集 main 表里**属于我们接口**的路由（dev 以 fnv- 开头）。
//
// 只过滤 dev 前缀、不改写任何东西：别人的 main 路由不是我们的观测面（也不该进 UI）。
// observed=false 的三种情形与 Counters 同构（表不存在/DryRun 未注入/权限不足），
// 其中权限不足返回 error（I1 同一条裁定：环境故障不许被吞成"没有路由"）。
func (l *Loader) MainRoutes(ctx context.Context) ([]MainRoute, bool, error) {
	argv := []string{ipBin, "-4", "-j", "route", "show", "table", "main"}
	res, err := l.runRaw(ctx, argv, ipTimeout)
	if err != nil {
		return nil, false, fmt.Errorf("netctl: main routes: %w", err)
	}
	if res.ExitCode != 0 {
		if deniedStderr(res.Stderr) {
			return nil, false, fmt.Errorf("netctl: main routes: 权限不足: %s", stderrOrNone(res.Stderr))
		}
		return nil, false, nil
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, false, nil
	}
	recs, perr := parseRouteJSON(res.Stdout, tableMainNumber)
	if perr != nil {
		return nil, false, fmt.Errorf("netctl: main routes: parse: %w", perr)
	}
	out := make([]MainRoute, 0, len(recs))
	for _, r := range recs {
		if !strings.HasPrefix(r.Dev, tunnelIfacePrefix) {
			continue
		}
		dst := r.Dst
		if dst == "" {
			dst = "default"
		}
		table := r.Table
		if table == 0 {
			table = tableMainNumber
		}
		out = append(out, MainRoute{Dst: dst, Dev: r.Dev, Table: table})
	}
	return out, true, nil
}

// IfaceCounters 是一个网络接口的累计字节数。
//
// Observed=false 表示**没读到**（接口不存在、sysfs 不可读、内容畸形），
// 它绝不等于"零流量"——两者在容量判断/计费/告警上完全不同。
type IfaceCounters struct {
	RxBytes  int64
	TxBytes  int64
	Observed bool
}

// ReadIfaceCounters 直接读 sysfs 的接口计数（不跑命令、不需要特权，DryRun 下也能读真机）。
//
// root 参数是为了单测能指向临时目录；生产传 "/sys"。
//
// 为什么要从 sysfs 读而不是 `ip -s link`：sysfs 是累计值（接口生命周期内单调递增），
// 文本输出会随 iproute2 版本变格式，而 sysfs 的路径与语义是内核 ABI。代价是它只覆盖
// **接口**维度，规则维度必须配合 nft 计数器（两者合起来才能区分"隧道里没流量"与
// "某条策略没命中"）。
func ReadIfaceCounters(root, iface string) IfaceCounters {
	if root == "" || iface == "" {
		return IfaceCounters{}
	}
	dir := filepath.Join(root, "class", "net", iface, "statistics")
	rx, err := readIntFile(filepath.Join(dir, "rx_bytes"))
	if err != nil {
		return IfaceCounters{}
	}
	tx, err := readIntFile(filepath.Join(dir, "tx_bytes"))
	if err != nil {
		// 只读到一个方向时返回未观测：半个计数比没有更容易误导（用户会以为"只出不进"）。
		return IfaceCounters{}
	}
	return IfaceCounters{RxBytes: rx, TxBytes: tx, Observed: true}
}

// readIntFile 读一个只含十进制整数的文件（sysfs 的计数文件就是这个形态）。
func readIntFile(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}
