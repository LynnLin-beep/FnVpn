package policy

import (
	"errors"
	"testing"
	"time"
)

func twoHopPolicy(switchback SwitchbackMode) Policy {
	return Policy{
		ID: "pol_a1b2c3d4", Name: "all", Enabled: true, Switchback: switchback,
		Match: Classifier{Fallback: true},
		Egress: []EgressHop{
			{Priority: 1, ProfileID: "prof_aaaaaaaa"},
			{Priority: 2, ProfileID: "prof_bbbbbbbb"},
		},
		Health: HealthPolicy{Method: "icmp"}, // 默认 hold_down_s=30 / fail=3 / recover=2
	}
}

var (
	profA = "prof_aaaaaaaa"
	profB = "prof_bbbbbbbb"
)

// 主隧道不可用 → 切备用（不等 hold-down）；首选恢复后必须等 hold-down 才回切。
func TestDecideSwitchesOnFailureAndFailsBackAfterHoldDown(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	health := map[string]Health{
		profA: {State: HealthDown},
		profB: {State: HealthUp, UpSince: t0},
	}
	active := map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}

	ev, act := Decide(DecideInput{Now: t0.Add(3 * time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health, Active: active})
	if len(ev) != 1 || ev[0].From != profA || ev[0].To != profB || ev[0].Reason != SwitchReasonFailover {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profB || !act[p.ID].Since.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("%+v", act)
	}

	// 首选恢复但 hold-down 未到（10s < 30s）→ 不回切。
	health[profA] = Health{State: HealthUp, UpSince: t0.Add(10 * time.Second)}
	ev, act = Decide(DecideInput{Now: t0.Add(20 * time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health, Active: act})
	if len(ev) != 0 || act[p.ID].ProfileID != profB {
		t.Fatalf("must stay on backup: %+v %+v", ev, act)
	}

	// hold-down 到期（45s - 10s = 35s ≥ 30s）→ 回切。
	ev, act = Decide(DecideInput{Now: t0.Add(45 * time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health, Active: act})
	if len(ev) != 1 || ev[0].To != profA || ev[0].Reason != SwitchReasonSwitchback {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profA {
		t.Fatalf("%+v", act)
	}
}

// manual / never 永不自动回切（manual 只能靠 ManualSwitch 显式触发）。
func TestDecideHonoursManualAndNever(t *testing.T) {
	for _, mode := range []SwitchbackMode{SwitchbackManual, SwitchbackNever} {
		p := twoHopPolicy(mode)
		health := map[string]Health{
			profA: {State: HealthUp, UpSince: t0},
			profB: {State: HealthUp, UpSince: t0},
		}
		ev, act := Decide(DecideInput{Now: t0.Add(time.Hour), Policies: []Policy{p},
			Tunnels: []string{profA, profB}, Health: health,
			Active: map[string]ActiveHop{p.ID: {ProfileID: profB, Since: t0}}})
		if len(ev) != 0 {
			t.Fatalf("%s must not switch back: %+v", mode, ev)
		}
		if act[p.ID].ProfileID != profB {
			t.Fatalf("%s must stick to backup: %+v", mode, act)
		}
	}
}

// degraded（活着但出不去）也是"不可用"：必须立刻切，不等 hold-down。
func TestDecideFailsOverFromDegradedImmediately(t *testing.T) {
	p := twoHopPolicy(SwitchbackNever) // never 也不该阻止"当前出口坏了"的切换
	health := map[string]Health{
		profA: {State: HealthDegraded},
		profB: {State: HealthUp, UpSince: t0},
	}
	ev, act := Decide(DecideInput{Now: t0.Add(time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health,
		Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}})
	if len(ev) != 1 || ev[0].Reason != SwitchReasonFailover || ev[0].To != profB {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profB {
		t.Fatalf("%+v", act)
	}
}

// unknown 不是"新目标"：主跑了但备用从没证明过，就不许切过去（那是赌博）。
// 一个可用候选都没有时按 R1 记 no-candidate（block/direct 由 DownMode 给出）。
func TestDecideRefusesUnprovenFailoverAndReportsNoCandidate(t *testing.T) {
	health := map[string]Health{
		profA: {State: HealthDegraded},
		profB: {State: HealthUnknown},
	}
	for _, mode := range []string{OnAllDownBlock, OnAllDownDirect} {
		p := twoHopPolicy(SwitchbackAuto)
		p.OnAllDown = mode
		ev, act := Decide(DecideInput{Now: t0.Add(time.Second), Policies: []Policy{p},
			Tunnels: []string{profA, profB}, Health: health,
			Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}})
		if len(ev) != 1 || ev[0].Reason != SwitchReasonNoCandidate || ev[0].To != "" {
			t.Fatalf("%s: %+v", mode, ev)
		}
		if ev[0].DownMode != mode {
			t.Fatalf("%s: DownMode=%q", mode, ev[0].DownMode)
		}
		if act[p.ID].ProfileID != "" {
			t.Fatalf("%s: %+v", mode, act)
		}
	}
}

// R1：on_all_down=block|direct 在决策层的两条路径 —— 出口都置回直连（""），
// 但事件带上 DownMode，编译层据此产出"阻断"或"明文回落"。
func TestDecideAllDownBlockVsDirect(t *testing.T) {
	health := map[string]Health{profA: {State: HealthDown}}
	for _, tc := range []struct{ mode, want string }{
		{OnAllDownBlock, OnAllDownBlock},
		{OnAllDownDirect, OnAllDownDirect},
	} {
		p := twoHopPolicy(SwitchbackAuto)
		p.OnAllDown = tc.mode
		p.Egress = []EgressHop{{Priority: 1, ProfileID: profA}}
		ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p},
			Tunnels: []string{profA}, Health: health,
			Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}})
		if len(ev) != 1 || ev[0].DownMode != tc.want || ev[0].From != profA {
			t.Fatalf("%s: %+v", tc.mode, ev)
		}
		if act[p.ID].ProfileID != "" {
			t.Fatalf("%s: %+v", tc.mode, act)
		}
	}
	// 默认（空值）= block：不能因为"没写"就悄悄回落明文。
	p := twoHopPolicy(SwitchbackAuto)
	if p.DownMode() != OnAllDownBlock {
		t.Fatalf("default down mode must be block, got %q", p.DownMode())
	}
}

// 显式直连候选永远可用（它不依赖隧道），且一旦它在优先级首位就永远选中。
func TestDecidePrefersExplicitDirectHop(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	p.Egress = []EgressHop{{Priority: 1, ProfileID: ""}, {Priority: 2, ProfileID: profB}}
	health := map[string]Health{profB: {State: HealthUp, UpSince: t0}}
	ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p},
		Tunnels: []string{profB}, Health: health, Active: nil})
	if len(ev) != 0 {
		t.Fatalf("initial pick must not be a switch event: %+v", ev)
	}
	if act[p.ID].ProfileID != "" {
		t.Fatalf("%+v", act)
	}
	// 当前出口是隧道、首选直连可用 → auto 模式立即回切（直连没有健康时钟）。
	ev, act = Decide(DecideInput{Now: t0.Add(time.Second), Policies: []Policy{p},
		Tunnels: []string{profB}, Health: health,
		Active: map[string]ActiveHop{p.ID: {ProfileID: profB, Since: t0}}})
	if len(ev) != 1 || ev[0].To != "" || ev[0].Reason != SwitchReasonSwitchback {
		t.Fatalf("%+v", ev)
	}
}

// 首次决策不算"切换"：不产生事件；允许退而选 unknown（否则每次重启都会全网阻断）。
func TestDecideInitialPickIsSilent(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	health := map[string]Health{profA: {State: HealthUnknown}}
	ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p},
		Tunnels: []string{profA}, Health: health, Active: map[string]ActiveHop{}})
	if len(ev) != 0 {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profA || !act[p.ID].Since.Equal(t0) {
		t.Fatalf("%+v", act)
	}
}

// unknown 的当前出口不会被无故踢走（零抖动）：重启后的第一轮不该触发一次切换。
func TestDecideKeepsCurrentWhenHealthUnknown(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	health := map[string]Health{
		profA: {State: HealthUnknown},
		profB: {State: HealthUp, UpSince: t0},
	}
	ev, act := Decide(DecideInput{Now: t0.Add(time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health,
		Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}})
	if len(ev) != 0 || act[p.ID].ProfileID != profA {
		t.Fatalf("%+v %+v", ev, act)
	}
}

// 幂等（零抖动）：同一输入连续跑两次，第二次必须零事件、Since 不变（不改写"生效时刻"）。
func TestDecideIsStable(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	health := map[string]Health{profA: {State: HealthUp, UpSince: t0}, profB: {State: HealthUp, UpSince: t0}}
	in := DecideInput{Now: t0.Add(time.Second), Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health,
		Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}}
	ev, act := Decide(in)
	if len(ev) != 0 || !act[p.ID].Since.Equal(t0) {
		t.Fatalf("%+v %+v", ev, act)
	}
	in.Now = t0.Add(2 * time.Second)
	in.Active = act
	ev, act = Decide(in)
	if len(ev) != 0 || !act[p.ID].Since.Equal(t0) {
		t.Fatalf("%+v %+v", ev, act)
	}
}

// 策略被编辑掉旧出口 → 当前出口"不再是候选"⇒ 必须切（否则规则集里留着一个坏出口）。
func TestDecideSwitchesWhenActiveHopRemoved(t *testing.T) {
	p := twoHopPolicy(SwitchbackNever)
	p.Egress = []EgressHop{{Priority: 1, ProfileID: profB}}
	health := map[string]Health{profA: {State: HealthUp, UpSince: t0}, profB: {State: HealthUp, UpSince: t0}}
	ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p},
		Tunnels: []string{profA, profB}, Health: health,
		Active: map[string]ActiveHop{p.ID: {ProfileID: profA, Since: t0}}})
	if len(ev) != 1 || ev[0].Reason != SwitchReasonFailover || ev[0].To != profB {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profB {
		t.Fatalf("%+v", act)
	}
}

// 未启用的策略不参与决策（也不出现在活动表里）。
func TestDecideSkipsDisabledPolicies(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	p.Enabled = false
	ev, act := Decide(DecideInput{Now: t0, Policies: []Policy{p}, Tunnels: []string{profA},
		Health: map[string]Health{profA: {State: HealthDown}}, Active: nil})
	if len(ev) != 0 || len(act) != 0 {
		t.Fatalf("%+v %+v", ev, act)
	}
}

// HopKind 把"阻断"与"直连"分开（M1.2）：两者在活动出口表里都是 ProfileID == ""，
// 只看它会把阻断读成直连。
func TestHopKind(t *testing.T) {
	p := twoHopPolicy(SwitchbackAuto)
	p.OnAllDown = OnAllDownBlock
	if got := p.HopKind(ActiveHop{}); got != HopKindUnknown {
		t.Fatalf("undecided must be unknown, got %q", got)
	}
	if got := p.HopKind(ActiveHop{ProfileID: profA, Since: t0}); got != HopKindTunnel {
		t.Fatalf("got %q", got)
	}
	if got := p.HopKind(ActiveHop{Since: t0}); got != HopKindBlocked {
		t.Fatalf("block mode + no direct hop must be blocked, got %q", got)
	}
	p.OnAllDown = OnAllDownDirect
	if got := p.HopKind(ActiveHop{Since: t0}); got != HopKindDirect {
		t.Fatalf("direct mode must be direct, got %q", got)
	}
	// 显式直连候选：出口 "" 是用户选择，与 on_all_down 无关。
	p.OnAllDown = OnAllDownBlock
	p.Egress = append(p.Egress, EgressHop{Priority: 3, ProfileID: ""})
	if got := p.HopKind(ActiveHop{Since: t0}); got != HopKindDirect {
		t.Fatalf("explicit direct hop must be direct, got %q", got)
	}
}

// ManualSwitch 是 manual 模式的唯一入口：必须校验目标、必须显式调用。
func TestManualSwitch(t *testing.T) {
	p := twoHopPolicy(SwitchbackManual)
	base := DecideInput{Now: t0.Add(time.Hour), Policies: []Policy{p},
		Tunnels: []string{profA, profB},
		Health: map[string]Health{
			profA: {State: HealthUp, UpSince: t0},
			profB: {State: HealthUp, UpSince: t0},
		},
		Active: map[string]ActiveHop{p.ID: {ProfileID: profB, Since: t0}}}

	ev, act, err := ManualSwitch(base, p.ID, profA)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Reason != SwitchReasonManual || ev.From != profB || ev.To != profA {
		t.Fatalf("%+v", ev)
	}
	if act[p.ID].ProfileID != profA {
		t.Fatalf("%+v", act)
	}

	// auto 模式拒绝人工切换（下一轮决策会立刻回切，骗人的按钮不如不给）。
	autoPol := twoHopPolicy(SwitchbackAuto)
	baseAuto := base
	baseAuto.Policies = []Policy{autoPol}
	if _, _, err := ManualSwitch(baseAuto, autoPol.ID, profA); !errors.Is(err, ErrManualNotAllowed) {
		t.Fatalf("want ErrManualNotAllowed under auto, got %v", err)
	}

	// 目标不在候选里 / 策略不存在 / 目标没证明可用 → 一律拒绝。
	if _, _, err := ManualSwitch(base, p.ID, "prof_cccccccc"); !errors.Is(err, ErrHopNotCandidate) {
		t.Fatalf("want ErrHopNotCandidate, got %v", err)
	}
	if _, _, err := ManualSwitch(base, "pol_ffffffff", profA); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("want ErrPolicyNotFound, got %v", err)
	}
	unproven := base
	unproven.Health = map[string]Health{profA: {State: HealthDegraded}, profB: {State: HealthUp, UpSince: t0}}
	if _, _, err := ManualSwitch(unproven, p.ID, profA); !errors.Is(err, ErrHopUnavailable) {
		t.Fatalf("want ErrHopUnavailable, got %v", err)
	}
	// 直连候选（""）是合法目标（显式直连）。
	direct := twoHopPolicy(SwitchbackManual)
	direct.Egress = append(direct.Egress, EgressHop{Priority: 3, ProfileID: ""})
	base.Policies = []Policy{direct}
	if ev, act, err := ManualSwitch(base, p.ID, ""); err != nil || act[p.ID].ProfileID != "" || ev.To != "" {
		t.Fatalf("direct target: ev=%+v act=%+v err=%v", ev, act, err)
	}
}
