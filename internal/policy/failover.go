package policy

import (
	"errors"
	"fmt"
	"time"
)

// SwitchEvent.Reason 的取值集合 —— 属于对外契约（事件 detail、UI 文案按它分支），
// 只能新增、不能改名。
const (
	// SwitchReasonFailover：当前出口不可用（degraded/down/接口没了/已不是候选），
	// 立刻切到下一个可用候选。故障切换**不等** hold-down。
	SwitchReasonFailover = "failover"
	// SwitchReasonSwitchback：首选候选恢复且持续 ≥ hold_down（switchback=auto），切回。
	SwitchReasonSwitchback = "switchback"
	// SwitchReasonManual：人工显式切回（switchback=manual 的唯一入口，见 ManualSwitch）。
	SwitchReasonManual = "manual"
	// SwitchReasonNoCandidate：一个可用候选都没有。具体后果由 DownMode 决定（R1）。
	SwitchReasonNoCandidate = "no-candidate"
)

var (
	// ErrManualNotAllowed：switchback=auto 时拒绝人工切换。
	//
	// 理由：auto 模式下**下一轮决策就会立刻回切**（首选已恢复且过了 hold-down），
	// 于是"人工切回去"只生效一个探测周期，用户看到的是"点了按钮又跳回来"。
	// 与其假装成功，不如明确告诉他：这条策略现在的语义是自动回切，要么改成 manual/never，
	// 要么等它自己稳。
	ErrManualNotAllowed = errors.New("policy: manual switch is not allowed while switchback=auto")
	// ErrPolicyNotFound：manual 操作指向不存在/未启用的策略。
	ErrPolicyNotFound = errors.New("policy: policy not found")
	// ErrHopNotCandidate：manual 操作指向的出口不在这条策略的候选里。
	ErrHopNotCandidate = errors.New("policy: target hop is not a candidate of this policy")
	// ErrHopUnavailable：目标出口此刻不可用（未在可用隧道池里，或健康不是 up）。
	// manual 回切到一条没有证明能用的隧道上是脚枪，必须拒绝。
	ErrHopUnavailable = errors.New("policy: target hop is not usable")
)

// SwitchEvent 是一次出口变更（或"没有可用出口"的判定）。
type SwitchEvent struct {
	PolicyID string
	From     string // profileID，"" = 直连
	To       string // profileID，"" = 直连
	Reason   string
	At       time.Time
	// DownMode 只在 Reason=no-candidate 时有值：block（默认，流量被阻断）
	// 或 direct（显式回落明文出口）。它由 Policy.DownMode() 给出，与编译层同源。
	DownMode string
}

// DecideInput 是决策的全部输入。**没有隐藏输入**（不读库、不读时钟）。
type DecideInput struct {
	Now      time.Time
	Policies []Policy
	// Tunnels 是可用隧道池（profile 存在且接口在）。不在池里的候选一律当"不可用"：
	// 我们无法探测一条不存在的接口（探测会 EPERM/ENODEV），把它当成"也许能用"就是赌博。
	Tunnels []string
	Health  map[string]Health
	Active  map[string]ActiveHop
}

// Decide 计算每条策略应该生效的出口，返回变更事件与新活动表。**纯函数**。
//
// 规则（顺序即优先级，改顺序就改语义）：
//  1. 直连候选（ProfileID == ""）永远可用 —— 它不依赖任何隧道；
//  2. 新出口只在 health=up 的候选里挑（unknown 不作为**新**目标：那是赌博）；
//  3. 当前出口没有已知问题（up/unknown）且仍是候选 ⇒ 不动（零抖动，spec §9.2）；
//  4. 当前出口不可用（degraded/down/从池里消失/已不是候选）⇒ 立即切换，不等 hold-down；
//  5. 当前可用、但有更优候选 ⇒ 只有 switchback=auto **且** 更优候选已持续 ≥ hold_down
//     才回切；manual/never 永不自动回切；
//  6. 从直连（含"全断回落"）切回隧道是改进，立即执行 —— 停留在明文出口是隐私风险；
//  7. 一个候选都没有 ⇒ 出口置 ""，事件 no-candidate（后果按 on_all_down，见 R1）。
//
// 首次决策（Active 里没有 Since）不算"切换"：不产生事件，只把结果写进活动表。
// 首次决策允许退而选 unknown 的候选 —— 否则服务刚起来的那几秒会把全部流量判成
// "无候选"而阻断（一次重启造成一次全网中断，比"用一条还没测出结论的隧道"更糟）。
func Decide(in DecideInput) ([]SwitchEvent, map[string]ActiveHop) {
	tuns := tunnelSet(in.Tunnels)
	out := make(map[string]ActiveHop, len(in.Policies))
	var events []SwitchEvent

	for i := range in.Policies {
		p := in.Policies[i]
		if !p.Enabled || p.ID == "" {
			continue
		}
		cfg := p.Health.Normalize()
		cur := in.Active[p.ID]
		initial := cur.Since.IsZero()
		best, ok := pickCandidate(in, p, tuns, initial)

		switch {
		case !ok:
			// 没有任何**已证明**可用的候选。但"没证明"不等于"坏了"：当前出口若仍然
			// 没有已知问题（up/unknown），就必须保留它 —— 否则服务刚起来的那一两秒
			// （探测还只有 1 次成功，health 仍是 unknown）会被判成"无候选"而全网阻断。
			if cur.ProfileID != "" && curUsable(in, p, cur.ProfileID, tuns) {
				out[p.ID] = cur
				continue
			}
			// 真·一个可用候选都没有：按 R1 记下"没得选"，出口置直连。
			if cur.ProfileID != "" {
				events = append(events, SwitchEvent{PolicyID: p.ID, From: cur.ProfileID, To: "",
					Reason: SwitchReasonNoCandidate, At: in.Now, DownMode: p.DownMode()})
				out[p.ID] = ActiveHop{ProfileID: "", Since: in.Now}
				continue
			}
			if initial {
				// 记住"已决策为无候选"，这样下一轮出现候选时才会有一次 failover 事件。
				out[p.ID] = ActiveHop{ProfileID: "", Since: in.Now}
				continue
			}
			out[p.ID] = cur

		case initial:
			out[p.ID] = ActiveHop{ProfileID: best.id, Since: in.Now}

		case best.id == cur.ProfileID:
			out[p.ID] = cur

		case cur.ProfileID == "":
			// 直连 → 隧道：立即切回（隐私优先，见规则 6）。
			events = append(events, SwitchEvent{PolicyID: p.ID, From: "", To: best.id,
				Reason: SwitchReasonFailover, At: in.Now})
			out[p.ID] = ActiveHop{ProfileID: best.id, Since: in.Now}

		case !curUsable(in, p, cur.ProfileID, tuns):
			events = append(events, SwitchEvent{PolicyID: p.ID, From: cur.ProfileID, To: best.id,
				Reason: SwitchReasonFailover, At: in.Now})
			out[p.ID] = ActiveHop{ProfileID: best.id, Since: in.Now}

		case switchbackAllowed(in, p, best.id, cfg):
			events = append(events, SwitchEvent{PolicyID: p.ID, From: cur.ProfileID, To: best.id,
				Reason: SwitchReasonSwitchback, At: in.Now})
			out[p.ID] = ActiveHop{ProfileID: best.id, Since: in.Now}

		default:
			out[p.ID] = cur
		}
	}
	return events, out
}

// ManualSwitch 是 switchback=manual 的**唯一**入口：人工把某条策略的出口切到指定候选。
//
// 为什么要显式函数而不是给 Switchback 加个 "now" 标志：manual 的语义是"人决定何时回切"，
// 它必须能被 API 层单独调用、单独审计（事件 reason=manual），而不是每轮决策里读一个
// 会被下一次决策消费掉的标志位。
func ManualSwitch(in DecideInput, policyID, target string) (SwitchEvent, map[string]ActiveHop, error) {
	var pol *Policy
	for i := range in.Policies {
		if in.Policies[i].ID == policyID {
			pol = &in.Policies[i]
			break
		}
	}
	if pol == nil || !pol.Enabled {
		return SwitchEvent{}, nil, fmt.Errorf("%w: %s", ErrPolicyNotFound, policyID)
	}
	if pol.switchbackMode() == SwitchbackAuto {
		return SwitchEvent{}, nil, fmt.Errorf("%w: %s", ErrManualNotAllowed, policyID)
	}
	if !isHop(*pol, target) {
		return SwitchEvent{}, nil, fmt.Errorf("%w: %q", ErrHopNotCandidate, target)
	}
	if target != "" {
		st, present := tunnelHealth(in, target, tunnelSet(in.Tunnels))
		if !present {
			return SwitchEvent{}, nil, fmt.Errorf("%w: %s is not in the available tunnel pool", ErrHopUnavailable, target)
		}
		if st != HealthUp {
			return SwitchEvent{}, nil, fmt.Errorf("%w: %s is %s (manual switchback requires up)", ErrHopUnavailable, target, st)
		}
	}
	next := make(map[string]ActiveHop, len(in.Active)+1)
	for k, v := range in.Active {
		next[k] = v
	}
	cur := in.Active[policyID]
	next[policyID] = ActiveHop{ProfileID: target, Since: in.Now}
	return SwitchEvent{PolicyID: policyID, From: cur.ProfileID, To: target,
		Reason: SwitchReasonManual, At: in.Now}, next, nil
}

// pickCandidate 按优先级挑一个可用候选。allowUnknown 只在"首次决策"时为 true（见 Decide 规则）。
//
// 直连候选一旦遇到就返回（它永远可用，且它在排序位置上就是用户的排序意图）。
func pickCandidate(in DecideInput, p Policy, tuns map[string]bool, allowUnknown bool) (hopPick, bool) {
	hops := p.HopsSorted()
	// ① 有证明的：直连，或 health=up。
	for _, h := range hops {
		if h.ProfileID == "" {
			return hopPick{id: "", prio: h.Priority}, true
		}
		if st, present := tunnelHealth(in, h.ProfileID, tuns); present && st == HealthUp {
			return hopPick{id: h.ProfileID, prio: h.Priority}, true
		}
	}
	if !allowUnknown {
		return hopPick{}, false
	}
	// ② 首次决策的退化选择：接口在、且没有已知问题（up 已在上轮筛掉，这里只剩 unknown）。
	for _, h := range hops {
		if h.ProfileID == "" {
			return hopPick{id: "", prio: h.Priority}, true
		}
		if st, present := tunnelHealth(in, h.ProfileID, tuns); present && st != HealthDegraded && st != HealthDown {
			return hopPick{id: h.ProfileID, prio: h.Priority}, true
		}
	}
	return hopPick{}, false
}

// HopKind 是"当前出口语义"的显式表达（观测与 UI 用）。
//
// 为什么需要它：编译产物里
//   - blocked = 保留 mark 0x5f00 + `drop`（R1，流量被阻断）；
//   - direct  = 不打标、`return`（走系统默认路由）。
//
// 而活动出口表里两者都是 `ProfileID == ""`（库的 policy_runtime.profile_id 只有 ”/
// profileID 两种取值，block 与 direct 无法持久化区分）。只靠 ProfileID 判断会把
// "流量被阻断"显示成"走直连"—— 那是一句会误导排障的谎报。这里按策略语义把它**推**出来，
// 不改表结构、也不新增持久化状态。
type HopKind string

const (
	// HopKindUnknown：还没决策过（活动出口的 Since 为零）。
	HopKindUnknown HopKind = "unknown"
	// HopKindTunnel：走某条隧道。
	HopKindTunnel HopKind = "tunnel"
	// HopKindDirect：走系统默认路由（显式直连候选，或 on_all_down=direct 的回落）。
	HopKindDirect HopKind = "direct"
	// HopKindBlocked：不产生可用出口，流量被阻断（on_all_down=block）。
	HopKindBlocked HopKind = "blocked"
)

// HopKind 返回该活动出口在这条策略语义下的类别。
func (p Policy) HopKind(active ActiveHop) HopKind {
	if active.Since.IsZero() {
		return HopKindUnknown
	}
	if active.ProfileID != "" {
		return HopKindTunnel
	}
	if isHop(p, "") {
		// 策略里显式排了"直连"候选：出口为 "" 是用户选择的直连。
		return HopKindDirect
	}
	if p.DownMode() == OnAllDownDirect {
		return HopKindDirect
	}
	return HopKindBlocked
}

// hopPick 是挑中的出口及其优先级。
type hopPick struct {
	id   string
	prio int
}

// curUsable 报告"当前出口是否没有已知问题"：
//   - 必须仍是这条策略的候选（策略被编辑掉了旧出口 ⇒ 必须切换）；
//   - 必须是池里的隧道且 health 没有已知问题（up/unknown）。
func curUsable(in DecideInput, p Policy, id string, tuns map[string]bool) bool {
	if !isHop(p, id) {
		return false
	}
	st, present := tunnelHealth(in, id, tuns)
	return present && st != HealthDegraded && st != HealthDown
}

// switchbackAllowed 判定自动回切（只有 auto 会回切）。
//
// 直连候选没有健康时钟：它不存在"恢复了吗"的问题，选中即生效。
// 隧道候选必须给出 UpSince（"从什么时候开始持续健康"）；拿不到就不回切 ——
// 没有时间证据就回切等于把 hold-down 关掉。
func switchbackAllowed(in DecideInput, p Policy, target string, cfg HealthPolicy) bool {
	if p.switchbackMode() != SwitchbackAuto {
		return false
	}
	if target == "" {
		return true
	}
	upSince := in.Health[target].UpSince
	if upSince.IsZero() {
		return false
	}
	hold := time.Duration(cfg.HoldDownS) * time.Second
	return !in.Now.Before(upSince.Add(hold))
}

// switchbackMode 归一空值：库里的默认值是 'auto'（迁移 0003），但手工构造的 Policy
// 可能把 Switchback 留空。留空 ≠ "never"，它只是"没写"，按默认 auto 处理。
func (p Policy) switchbackMode() SwitchbackMode {
	if p.Switchback == "" {
		return SwitchbackAuto
	}
	return p.Switchback
}

// tunnelSet 把可用隧道池转成集合（每个策略每轮决策都会查很多次）。
func tunnelSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id != "" {
			out[id] = true
		}
	}
	return out
}

// tunnelHealth 返回候选的健康状态；present=false 表示"不在可用池里"（不可当出口）。
func tunnelHealth(in DecideInput, id string, tuns map[string]bool) (HealthState, bool) {
	if !tuns[id] {
		return HealthDown, false
	}
	st := in.Health[id].State
	if st == "" {
		st = HealthUnknown
	}
	return st, true
}

// isHop 报告 id 是否在这条策略的候选里（id="" 要求存在一个直连候选）。
func isHop(p Policy, id string) bool {
	for _, h := range p.Egress {
		if h.ProfileID == id {
			return true
		}
	}
	return false
}
