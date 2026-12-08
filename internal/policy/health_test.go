package policy

import (
	"testing"
	"time"
)

// t0 是所有时间断言的基准（注入时钟：状态机内部不读 time.Now）。
var t0 = time.Unix(1700000000, 0).UTC()

func testHealthPolicy() HealthPolicy {
	return HealthPolicy{FailThreshold: 3, RecoverThreshold: 2, IntervalMS: 1000, TimeoutMS: 700}.Normalize()
}

// 阈值与 degraded 窗口：up --F fail--> degraded --F fail--> down --R ok--> up。
func TestHealthThresholdsAndDegradedWindow(t *testing.T) {
	h := testHealthPolicy()
	hst := Health{}

	// unknown → up 需要 recover_threshold 次成功（先证明它活着）。
	hst = hst.Observe(true, t0, h)
	if hst.State != HealthUnknown {
		t.Fatalf("one success must not be up yet: %+v", hst)
	}
	hst = hst.Observe(true, t0.Add(time.Second), h)
	if hst.State != HealthUp || !hst.UpSince.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v", hst)
	}

	// 连续 fail_threshold 次失败 → degraded（不是立刻 down：这是"活着但出不去"的可观测窗口）。
	for i := 0; i < 3; i++ {
		hst = hst.Observe(false, t0.Add(time.Duration(i+2)*time.Second), h)
	}
	if hst.State != HealthDegraded {
		t.Fatalf("want degraded, got %s", hst.State)
	}
	if !hst.LastChange.Equal(t0.Add(4 * time.Second)) {
		t.Fatalf("last change %v", hst.LastChange)
	}

	// 再来 fail_threshold 次（累计 2×F）→ down。
	for i := 0; i < 3; i++ {
		hst = hst.Observe(false, t0.Add(time.Duration(i+5)*time.Second), h)
	}
	if hst.State != HealthDown {
		t.Fatalf("want down, got %s", hst.State)
	}

	// 恢复需 recover_threshold 次（单次成功不能把 down 变 up）。
	hst = hst.Observe(true, t0.Add(20*time.Second), h)
	if hst.State != HealthDown {
		t.Fatalf("single success must not recover: %s", hst.State)
	}
	hst = hst.Observe(true, t0.Add(21*time.Second), h)
	if hst.State != HealthUp || !hst.UpSince.Equal(t0.Add(21*time.Second)) {
		t.Fatalf("want up with fresh UpSince, got %+v", hst)
	}
}

// 抖动不能把计数带过去：成功一次要清掉 ConsecFail，反之亦然。
func TestHealthCounterReset(t *testing.T) {
	h := testHealthPolicy()
	hst := Health{}
	hst = hst.Observe(false, t0, h)
	hst = hst.Observe(true, t0.Add(time.Second), h)
	if hst.ConsecFail != 0 || hst.ConsecOK != 1 {
		t.Fatalf("%+v", hst)
	}
	hst = hst.Observe(false, t0.Add(2*time.Second), h)
	if hst.ConsecOK != 0 || hst.ConsecFail != 1 {
		t.Fatalf("%+v", hst)
	}
}

// 从 unknown 起步（从没成过一次）也必须按同一阈值走：连续 F 次失败 = degraded，
// 累计 2×F = down。死守 unknown 会把切换推迟到 2×F，直接撞穿 5s 预算。
func TestHealthFromUnknownUsesSameThresholds(t *testing.T) {
	h := testHealthPolicy()
	hst := Health{}
	for i := 0; i < h.FailThreshold-1; i++ {
		hst = hst.Observe(false, t0.Add(time.Duration(i)*time.Second), h)
	}
	if hst.State != HealthUnknown {
		t.Fatalf("before F failures we have no verdict: %s", hst.State)
	}
	hst = hst.Observe(false, t0.Add(time.Duration(h.FailThreshold-1)*time.Second), h)
	if hst.State != HealthDegraded {
		t.Fatalf("want degraded after F failures, got %s", hst.State)
	}
	for i := 0; i < h.FailThreshold; i++ {
		hst = hst.Observe(false, t0.Add(time.Duration(h.FailThreshold+i)*time.Second), h)
	}
	if hst.State != HealthDown {
		t.Fatalf("want down after 2×F failures, got %s", hst.State)
	}
}

// degraded 的退出：连续 recover_threshold 次成功 → up（且 UpSince 重置成这一轮）。
func TestHealthLeavesDegradedOnRecovery(t *testing.T) {
	h := testHealthPolicy()
	hst := Health{State: HealthUp, ConsecOK: h.RecoverThreshold, UpSince: t0}
	for i := 0; i < h.FailThreshold; i++ {
		hst = hst.Observe(false, t0.Add(time.Duration(i+1)*time.Second), h)
	}
	if hst.State != HealthDegraded {
		t.Fatalf("want degraded, got %s", hst.State)
	}
	hst = hst.Observe(true, t0.Add(10*time.Second), h)
	if hst.State != HealthDegraded {
		t.Fatalf("one success must not leave degraded: %s", hst.State)
	}
	hst = hst.Observe(true, t0.Add(11*time.Second), h)
	if hst.State != HealthUp || !hst.UpSince.Equal(t0.Add(11*time.Second)) {
		t.Fatalf("want up with reset UpSince, got %+v", hst)
	}
}

// 可选择性：只有 up 能当**新**出口；unknown 只用于"保留当前出口"（不撒谎也不自伤）。
func TestHealthSelectability(t *testing.T) {
	cases := []struct {
		st        HealthState
		selectabl bool
		usable    bool
	}{
		{HealthUnknown, false, true},
		{HealthUp, true, true},
		{HealthDegraded, false, false},
		{HealthDown, false, false},
		{"", false, true}, // 空状态按 unknown 处理（库里的旧行没有这一列时）
	}
	for _, c := range cases {
		h := Health{State: c.st}
		if h.Selectable() != c.selectabl {
			t.Fatalf("%q selectable=%v", c.st, h.Selectable())
		}
		if h.Usable() != c.usable {
			t.Fatalf("%q usable=%v", c.st, h.Usable())
		}
	}
}

// RTT 只在成功时记录；失败必须清零（不留旧值，否则 UI 会显示"200ms 但失败"）。
func TestHealthRTT(t *testing.T) {
	h := testHealthPolicy()
	hst := Health{}
	hst = hst.ObserveRTT(true, 42*time.Millisecond, t0, h)
	if hst.LastRTT != 42*time.Millisecond {
		t.Fatalf("rtt %v", hst.LastRTT)
	}
	if !hst.LastOK.Equal(t0) {
		t.Fatalf("lastOK %v", hst.LastOK)
	}
	hst = hst.Observe(false, t0.Add(time.Second), h)
	if hst.LastRTT != 0 {
		t.Fatalf("failure must clear rtt, got %v", hst.LastRTT)
	}
	if !hst.LastOK.Equal(t0) {
		t.Fatalf("failure must not move lastOK: %v", hst.LastOK)
	}
}

// 时间只从入参来：同一组 (ok,at,cfg) 对同一初态必然得到同一结果（可重放）。
func TestHealthObserveIsPure(t *testing.T) {
	h := testHealthPolicy()
	start := Health{State: HealthUp, ConsecOK: 2, UpSince: t0, LastChange: t0}
	a := start.Observe(false, t0.Add(time.Second), h)
	b := start.Observe(false, t0.Add(time.Second), h)
	if a != b {
		t.Fatalf("not pure: %+v vs %+v", a, b)
	}
	if start.State != HealthUp || start.ConsecFail != 0 {
		t.Fatalf("input mutated: %+v", start)
	}
}
