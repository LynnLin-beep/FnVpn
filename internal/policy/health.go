package policy

import "time"

// HealthState 是单条隧道的健康状态（spec §8.4 + §9.1 的 degraded 显式建模）。
type HealthState string

const (
	// HealthUnknown：还没有足够的观测（刚启动、刚改策略）。它不是"坏"，也不是"好"。
	HealthUnknown HealthState = "unknown"
	// HealthUp：连续 recover_threshold 次探测成功。
	HealthUp HealthState = "up"
	// HealthDegraded：活着但出不去（接口在、探测连续失败）。软路由最常见的真实态。
	HealthDegraded HealthState = "degraded"
	// HealthDown：连续 2×fail_threshold 次失败，已经不再尝试拿它做出口。
	HealthDown HealthState = "down"
)

// Health 是单隧道的健康状态。纯数据 + 纯转换：
//
//	unknown --ok×R--> up --fail×F--> degraded --fail×F--> down --ok×R--> up
//	unknown --fail×F--> degraded（从没成过也不许"死守 unknown"，否则切换要等到 2×F）
//	degraded/down --ok×R--> up
//
// 「先 degraded 再 down」是刻意的，理由有两个：
//  1. 语义：degraded = "隧道在但出不去"，把它糊成 down 会让用户看到"接口没了"而不是
//     "网断了"——这两种故障的处置完全不同（spec §9.1）；
//  2. 预算：切换必须 ≤5s。检测耗时 ≈ interval × fail_threshold（默认 1s×3 = 3s），
//     到 degraded 就必须开始切；down 只是"再多失败一轮"，用于 UI 与事件分级。
//
// 所有时间都来自入参（**没有 time.Now、没有 Sleep**）：状态机的每条边都能用注入时钟
// 逐毫秒断言。
type Health struct {
	State      HealthState
	ConsecFail int
	ConsecOK   int
	UpSince    time.Time
	LastChange time.Time
	LastOK     time.Time
	LastRTT    time.Duration
}

// Observe 吸收一次探测结果并返回新状态（值语义，调用方负责保存）。
//
// ok=false 时 RTT 清零：一条失败的探测没有"时延"可言，留着旧值会让 UI 显示
// "200ms 但失败"，自相矛盾。
func (h Health) Observe(ok bool, at time.Time, cfg HealthPolicy) Health {
	return h.ObserveRTT(ok, 0, at, cfg)
}

// ObserveRTT 是 Observe 的带时延版本（成功时记录 RTT）。
func (h Health) ObserveRTT(ok bool, rtt time.Duration, at time.Time, cfg HealthPolicy) Health {
	cfg = cfg.Normalize()
	// 零值 Health 的 State 是 ""（从没观测过）—— 归一成 unknown，别让它作为"第四种状态"
	// 泄漏到调用方（决策/UI 只认四个常量）。
	if h.State == "" {
		h.State = HealthUnknown
	}
	out := h
	if ok {
		out.ConsecOK, out.ConsecFail = h.ConsecOK+1, 0
		out.LastOK, out.LastRTT = at, rtt
		if h.State != HealthUp && out.ConsecOK >= cfg.RecoverThreshold {
			// UpSince 是"从什么时候开始持续健康"：它既是回切 hold-down 的计时起点，
			// 也是 UI 上的"已恢复多久"。每次重新进入 up 都必须重置，否则 hold-down
			// 会拿着上一轮的旧时间戳立刻回切（等于没有防抖）。
			out.UpSince = at
			out.State = HealthUp
		}
	} else {
		out.ConsecFail, out.ConsecOK = h.ConsecFail+1, 0
		out.LastRTT = 0
		// 先判 down 再判 degraded：两个条件在 ConsecFail ≥ 2F 时同时成立，
		// 顺序写反会让状态永远停在 degraded（switch 只走第一个匹配分支）。
		switch {
		case (h.State == HealthDegraded || h.State == HealthUnknown) && out.ConsecFail >= 2*cfg.FailThreshold:
			// down 的门槛是累计 2×F：从 degraded 再失败 F 次才宣布"不试了"。
			// 它不参与切换决策（degraded 已经不可用），只影响 UI/事件的严重度。
			out.State = HealthDown
		case h.State != HealthDown && out.ConsecFail >= cfg.FailThreshold:
			// unknown 也走这条：连续 F 次失败就已经是"接口在但出不去"的观测结论，
			// 死守 unknown 会让切换推迟到 2×F（6 次 = 6s），直接撞穿 5s 预算。
			out.State = HealthDegraded
		}
	}
	if out.State != h.State {
		out.LastChange = at
	}
	return out
}

// Selectable 报告该状态能否作为**新的**出口（只有 up）。
//
// unknown 不在这里放行：把流量切到一条从未探测成功的隧道上是赌博，不是故障切换。
// （当前已在用 unknown 的隧道不会被无故踢走 —— 那是 Decide 的 retain 规则，不是这里。）
func (h Health) Selectable() bool { return h.state() == HealthUp }

// Usable 报告该状态是否"没有已知问题"（up 或 unknown）。
//
// 用在"保留当前出口"的判定上：unknown 意味着"我们还没测出结论"，凭这个就把正在跑
// 的出口切走属于自伤（每次重启都会触发一次抖动）。degraded/down 是已知问题，必须切。
func (h Health) Usable() bool { return h.State == HealthUp || h.state() == HealthUnknown }

// state 归一零值：零值 Health（从没观测过）等价于 unknown。
func (h Health) state() HealthState {
	if h.State == "" {
		return HealthUnknown
	}
	return h.State
}
