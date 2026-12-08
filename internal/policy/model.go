package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// PortRange 是端口段条件。Proto 只允许 tcp|udp（nft 的 l4proto + dport 两个维度）。
type PortRange struct {
	Proto string `json:"proto"` // tcp|udp
	From  uint16 `json:"from"`
	To    uint16 `json:"to"`
}

// Classifier 是五维分类条件，各维度之间是 **AND**。
// Cgroups 只在 nft 的 output 钩子可用（转发流量没有 socket）→ 带 Cgroups 的策略只对
// 本机进程生效，编译器不会把它放进 mark_pre 链。
type Classifier struct {
	SrcCIDRs []netip.Prefix `json:"src_cidrs,omitempty"`
	DstCIDRs []netip.Prefix `json:"dst_cidrs,omitempty"`
	Ports    []PortRange    `json:"ports,omitempty"`
	Cgroups  []string       `json:"cgroups,omitempty"`
	Fallback bool           `json:"fallback,omitempty"`
}

// EgressHop 是候选出口；ProfileID 为空表示直连（不打标，走 main 表）。
type EgressHop struct {
	Priority  int    `json:"priority"` // 1 = 首选，唯一且从 1 连续
	ProfileID string `json:"profile_id,omitempty"`
}

type SwitchbackMode string

const (
	SwitchbackAuto   SwitchbackMode = "auto"
	SwitchbackManual SwitchbackMode = "manual"
	SwitchbackNever  SwitchbackMode = "never"
)

// OnAllDown 的取值（全局裁定 R1，2026-12-07）。默认 block：
// 全候选不可用时宁可丢包，也不静默回落到明文出口 —— 对隐私类流量（BT/PT），
// "断网"是可见且可恢复的故障，"悄悄走直连"是不可见的隐私事故。
const (
	OnAllDownBlock  = "block"  // 不产生可用 mark；编译期移除该策略的 mark 规则并改写保留 mark
	OnAllDownDirect = "direct" // 显式选择：不标记，走系统默认路由（同时写 warning 事件）
)

// HealthPolicy：间隔取 1000ms（spec 正文写 5s）——S2 要求 ≤5s 完成切换，
// 检测耗时 ≈ interval × fail_threshold = 1s×3 = 3s，才留得下装载与自检余量。
type HealthPolicy struct {
	Method           string       `json:"method"`
	Targets          []netip.Addr `json:"targets"`
	Port             uint16       `json:"port,omitempty"`
	IntervalMS       int          `json:"interval_ms"`
	TimeoutMS        int          `json:"timeout_ms"`
	FailThreshold    int          `json:"fail_threshold"`
	RecoverThreshold int          `json:"recover_threshold"`
	HoldDownS        int          `json:"hold_down_s"`
}

func (h HealthPolicy) Normalize() HealthPolicy {
	if h.Method == "" {
		h.Method = "icmp"
	}
	if len(h.Targets) == 0 {
		h.Targets = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("223.5.5.5")}
	}
	if h.Method == "tcp" && h.Port == 0 {
		h.Port = 443
	}
	if h.IntervalMS <= 0 {
		h.IntervalMS = 1000
	}
	if h.TimeoutMS <= 0 {
		h.TimeoutMS = 700
	}
	if h.FailThreshold <= 0 {
		h.FailThreshold = 3
	}
	if h.RecoverThreshold <= 0 {
		h.RecoverThreshold = 2
	}
	if h.HoldDownS <= 0 {
		h.HoldDownS = 30
	}
	return h
}

// Validate 是纯函数；默认值必须自身合法。
func (h HealthPolicy) Validate(field string) []domain.Issue {
	var iss []domain.Issue
	n := h.Normalize()
	if n.Method != "icmp" && n.Method != "tcp" {
		iss = append(iss, issue(field+".method", "PROBE_METHOD_INVALID", "探测方式必须是 icmp 或 tcp", "默认 icmp"))
	}
	if len(n.Targets) < 1 || len(n.Targets) > 4 {
		iss = append(iss, issue(field+".targets", "PROBE_TARGET_INVALID", "探测目标必须是 1-4 个 IP", "默认 1.1.1.1 与 223.5.5.5"))
	}
	for _, a := range n.Targets {
		if !a.IsValid() || !a.Is4() || a.IsUnspecified() {
			iss = append(iss, issue(field+".targets", "PROBE_TARGET_INVALID", "探测目标必须是合法 IPv4", "例如 1.1.1.1"))
		}
	}
	if n.IntervalMS < 200 || n.IntervalMS > 60000 {
		iss = append(iss, issue(field+".interval_ms", "PROBE_INTERVAL_INVALID", "探测间隔 200-60000 ms", "要 ≤5s 切换建议 1000"))
	}
	if n.TimeoutMS < 100 || n.TimeoutMS >= n.IntervalMS {
		iss = append(iss, issue(field+".timeout_ms", "PROBE_TIMEOUT_INVALID", "单次超时 ≥100ms 且小于间隔", "建议 700"))
	}
	if n.FailThreshold < 1 || n.FailThreshold > 20 || n.RecoverThreshold < 1 || n.RecoverThreshold > 20 {
		iss = append(iss, issue(field+".fail_threshold", "PROBE_THRESHOLD_INVALID", "失败/恢复阈值 1-20", "默认 3 / 2"))
	}
	if n.HoldDownS < 0 || n.HoldDownS > 3600 {
		iss = append(iss, issue(field+".hold_down_s", "PROBE_HOLDDOWN_INVALID", "回切延迟 0-3600 秒", "默认 30"))
	}
	return iss
}

func issue(field, code, msg, hint string) domain.Issue {
	return domain.Issue{Field: field, Code: code, Severity: domain.SeverityError, Message: msg, Hint: hint}
}

func (c Classifier) Validate(field string) []domain.Issue {
	var iss []domain.Issue
	for _, p := range append(append([]netip.Prefix{}, c.SrcCIDRs...), c.DstCIDRs...) {
		if !p.IsValid() || !p.Addr().Is4() {
			iss = append(iss, issue(field, "PREFIX_INVALID", "分类条件只支持 IPv4 网段", "例如 0.0.0.0/0"))
			break
		}
	}
	for _, pr := range c.Ports {
		if pr.Proto != "tcp" && pr.Proto != "udp" {
			iss = append(iss, issue(field+".ports", "PORT_PROTO_INVALID", "端口协议必须是 tcp 或 udp", ""))
		}
		if pr.From == 0 || pr.From > pr.To {
			iss = append(iss, issue(field+".ports", "PORT_RANGE", "端口段非法（起始 ≥1 且 ≤结束）", "例如 51413-51413"))
		}
	}
	for _, cg := range c.Cgroups {
		if err := ValidateCgroupPath(cg); err != nil {
			iss = append(iss, issue(field+".cgroups", "CGROUP_PATH_INVALID", err.Error(),
				"填 cgroup v2 相对路径，如 system.slice/qbittorrent.service"))
		}
	}
	if c.Fallback && (len(c.SrcCIDRs)+len(c.DstCIDRs)+len(c.Ports)+len(c.Cgroups)) > 0 {
		iss = append(iss, domain.Issue{Field: field + ".fallback", Code: "FALLBACK_NOT_EXCLUSIVE",
			Severity: domain.SeverityWarning, Message: "兜底策略同时带了条件，条件会被忽略"})
	}
	return iss
}

// ValidateCgroupPath 校验会逐字进规则集文本的 cgroup 路径。
func ValidateCgroupPath(p string) error {
	if p == "" {
		return fmt.Errorf("cgroup 路径不能为空")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return fmt.Errorf("cgroup 路径不能以 / 开头或结尾: %q", p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return fmt.Errorf("cgroup 路径不能包含 .. 或 //: %q", p)
	}
	if strings.ContainsAny(p, "\"'\\\n\r\t ;|&$`()<>") {
		return fmt.Errorf("cgroup 路径包含非法字符: %q", p)
	}
	return nil
}

// CgroupLevel 返回 nft `socket cgroupv2 level N` 的 N（= 路径分量数）。
// level 必须等于分量数：nft 的 level 是"从根的相对层级"，不是"深一层"。
func CgroupLevel(p string) int { return len(strings.Split(p, "/")) }

type Policy struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Enabled    bool           `json:"enabled"`
	SortOrder  int            `json:"sort_order"`
	Match      Classifier     `json:"match"`
	Egress     []EgressHop    `json:"egress"`
	Health     HealthPolicy   `json:"health"`
	Switchback SwitchbackMode `json:"switchback"`
	// OnAllDown 是全局裁定 R1：全候选不可用时 block（默认）还是 direct。
	OnAllDown string `json:"on_all_down,omitempty"`
}

// OnAllDownValue 归一 OnAllDown 取值："" → block（默认），其余合法值原样返回。
//
// 这个取值集合**只在这里定义一次**：模型的 Validate 与 store 的写入归一都调它，
// 免得"校验接受 block|direct 之外的写法、写入又悄悄归一"这类两处漂移。
func OnAllDownValue(v string) (string, bool) {
	switch v {
	case "", OnAllDownBlock:
		return OnAllDownBlock, true
	case OnAllDownDirect:
		return OnAllDownDirect, true
	}
	return "", false
}

// DownMode 返回生效的 OnAllDown：空值 = 默认 block。
// 未知值（Validate 已拒绝，正常路径不会到这里）也收敛到 block —— 安全默认优先。
func (p Policy) DownMode() string {
	if v, ok := OnAllDownValue(p.OnAllDown); ok {
		return v
	}
	return OnAllDownBlock
}

// HopsSorted 返回按优先级升序的副本（不改动入参）。
func (p Policy) HopsSorted() []EgressHop {
	out := append([]EgressHop(nil), p.Egress...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}

// Validate 是纯函数。
func (p Policy) Validate() []domain.Issue {
	var iss []domain.Issue
	if p.Name == "" {
		iss = append(iss, issue("name", "NAME_REQUIRED", "策略名不能为空", ""))
	}
	iss = append(iss, p.Match.Validate("match")...)
	iss = append(iss, p.Health.Validate("health")...)
	switch p.Switchback {
	case "", SwitchbackAuto, SwitchbackManual, SwitchbackNever:
	default:
		iss = append(iss, issue("switchback", "SWITCHBACK_INVALID", "回切策略只能是 auto|manual|never", ""))
	}
	if _, ok := OnAllDownValue(p.OnAllDown); !ok {
		iss = append(iss, issue("on_all_down", "ON_ALL_DOWN_INVALID", "全断时行为只能是 block|direct",
			"默认 block（不回落明文出口）；确认要走系统默认路由时才选 direct"))
	}
	if len(p.Egress) == 0 {
		iss = append(iss, issue("egress", "EGRESS_EMPTY", "至少需要一个候选出口", "可以选「直连」作为兜底候选"))
	}
	seen, maxPrio := map[int]bool{}, 0
	for _, h := range p.Egress {
		if h.Priority < 1 {
			iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须 ≥1", ""))
			continue
		}
		if seen[h.Priority] {
			iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须唯一", ""))
		}
		seen[h.Priority] = true
		if h.Priority > maxPrio {
			maxPrio = h.Priority
		}
	}
	for i := 1; i <= maxPrio; i++ {
		if !seen[i] {
			iss = append(iss, issue("egress.priority", "HOP_PRIORITY_INVALID", "候选优先级必须从 1 连续编号", "删掉空档或补一个候选"))
			break
		}
	}
	return iss
}

// ActiveHop 是策略当前生效的出口（ProfileID 为 "" 表示直连）。
type ActiveHop struct {
	ProfileID string    `json:"profile_id"`
	Since     time.Time `json:"since"`
}

// Marshal/Unmarshal 让「库里的 JSON」与「API 契约」共用同一形状。
func MarshalClassifier(c Classifier) (string, error) {
	b, err := json.Marshal(c)
	return string(b), err
}
func MarshalHealth(h HealthPolicy) (string, error) { b, err := json.Marshal(h); return string(b), err }

func UnmarshalClassifier(s string) (Classifier, error) {
	var c Classifier
	if strings.TrimSpace(s) == "" {
		return c, nil
	}
	return c, json.Unmarshal([]byte(s), &c)
}

func UnmarshalHealth(s string) (HealthPolicy, error) {
	var h HealthPolicy
	if strings.TrimSpace(s) == "" {
		return h.Normalize(), nil
	}
	if err := json.Unmarshal([]byte(s), &h); err != nil {
		return h, err
	}
	return h.Normalize(), nil
}
