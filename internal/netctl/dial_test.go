package netctl

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

// 接口名是我们自己的命名空间：既挡注入（设备名会被内核接收），
// 也保证"探测的是隧道"而不是用户随手填的 eth0（否则健康检查测的是"本机有没有网"）。
func TestValidateBindDevice(t *testing.T) {
	for _, ok := range []string{"fnv-wg1", "fnv-ovpn12", "fnv-ike254"} {
		if err := ValidateBindDevice(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "eth0", "fnv-wg", "fnv-wg1;reboot", "fnv-wg1 ", "../etc", "fnv-xyz1", "fnv-wg1234"} {
		if err := ValidateBindDevice(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

// fakeSockOpts 是注入的 socket 接口：记录每条 setsockopt，并可按需模拟读回。
type fakeSockOpts struct {
	sets   []string
	mark   int
	getErr error
	setErr error
	// setIntErr 只让 SO_MARK 的 setsockopt 失败（setErr 会先命中 bind 分支，
	// 单独留一个字段才能在"bind 已成功"的前提下测 mark 分支的错误链）。
	setIntErr error
	noStore   bool // true 时读回不反映写入（模拟"setsockopt 成功但 mark 没生效"）
}

func (f *fakeSockOpts) SetString(level, opt int, value string) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.sets = append(f.sets, fmt.Sprintf("setstr(%d,%d,%s)", level, opt, value))
	return nil
}

func (f *fakeSockOpts) SetInt(level, opt int, value int) error {
	if f.setIntErr != nil {
		return f.setIntErr
	}
	if f.setErr != nil {
		return f.setErr
	}
	f.sets = append(f.sets, fmt.Sprintf("setint(%d,%d,%d)", level, opt, value))
	if !f.noStore {
		f.mark = value
	}
	return nil
}

func (f *fakeSockOpts) GetInt(level, opt int) (int, error) {
	if f.getErr != nil {
		return 0, f.getErr
	}
	f.sets = append(f.sets, fmt.Sprintf("getint(%d,%d)", level, opt))
	return f.mark, nil
}

// C1：探测 socket 必须同时设 SO_BINDTODEVICE 与 SO_MARK（且 mark 是隧道的 0x560N），
// 顺序是先绑接口、再打标、最后读回校验。
func TestApplySocketOptionsSetsBindAndMark(t *testing.T) {
	f := &fakeSockOpts{}
	if err := applySocketOptions(f, SocketOptions{BindToDevice: "fnv-wg1", Mark: 0x5601}); err != nil {
		t.Fatal(err)
	}
	want := []string{"setstr(1,25,fnv-wg1)", "setint(1,36,22017)", "getint(1,36)"}
	if len(f.sets) != len(want) {
		t.Fatalf("sets=%v, want %v", f.sets, want)
	}
	for i := range want {
		if f.sets[i] != want[i] {
			t.Fatalf("sets[%d]=%q, want %q", i, f.sets[i], want[i])
		}
	}
}

// C1②：mark=0 必须直接失败（ErrProbeMarkUnset），且**一条 setsockopt 都不许发** ——
// 没有 mark 的探测走 main 表，测的是"本机有没有网"。
func TestApplySocketOptionsRejectsZeroMark(t *testing.T) {
	f := &fakeSockOpts{}
	err := applySocketOptions(f, SocketOptions{BindToDevice: "fnv-wg1"})
	if !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset, got %v", err)
	}
	if len(f.sets) != 0 {
		t.Fatalf("no setsockopt may be attempted, got %v", f.sets)
	}
}

// C1：setsockopt 报成功但读回不一致 ⇒ 仍然是 ErrProbeMarkUnset（不变量违反要 fail-closed）。
func TestApplySocketOptionsVerifiesReadback(t *testing.T) {
	f := &fakeSockOpts{noStore: true}
	err := applySocketOptions(f, SocketOptions{BindToDevice: "fnv-wg1", Mark: 0x5602})
	if !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset on readback mismatch, got %v", err)
	}
	f2 := &fakeSockOpts{getErr: errors.New("ENOPROTOOPT")}
	if err := applySocketOptions(f2, SocketOptions{Mark: 0x5602}); !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("want ErrProbeMarkUnset on getsockopt failure, got %v", err)
	}
}

// 权限类 errno（EPERM/EACCES）必须能从**错误链**里读出来。
//
// 为什么这条断言在 netctl 侧也要有：probe.IsFatal 是靠 errors.Is 判定的，而它看到的是
// 本包包装后的错误。bind 分支原本就用 %w（保留链），mark 分支曾用 %v（链断在这里），
// 于是"setsockopt(SO_MARK) 权限不足"在 probe 眼里退化成一个普通错误 ⇒ 被算成
// "隧道不通" ⇒ 全 down ⇒ on_all_down=block ⇒ 断网。两处都必须保留 %w。
func TestApplySocketOptionsKeepsPermissionErrno(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EACCES} {
		// bind 分支。
		if err := applySocketOptions(&fakeSockOpts{setErr: errno},
			SocketOptions{BindToDevice: "fnv-wg1", Mark: 0x5601}); !errors.Is(err, errno) {
			t.Fatalf("bind %v: errno lost in error chain: %v", errno, err)
		}
		// mark 分支（bind 已成功）。
		err := applySocketOptions(&fakeSockOpts{setIntErr: errno},
			SocketOptions{BindToDevice: "fnv-wg1", Mark: 0x5601})
		if !errors.Is(err, errno) {
			t.Fatalf("mark %v: errno lost in error chain: %v", errno, err)
		}
		// 同时仍要保留 ErrProbeMarkUnset（"mark 没设上"这条不变量不能被权限错误吃掉）。
		if !errors.Is(err, ErrProbeMarkUnset) {
			t.Fatalf("mark %v: must still report ErrProbeMarkUnset: %v", errno, err)
		}
	}
}

// 非法接口名在**设置选项之前**就被拒绝（不建 socket、不发 setsockopt）。
func TestApplySocketOptionsValidatesDevice(t *testing.T) {
	f := &fakeSockOpts{}
	if err := applySocketOptions(f, SocketOptions{BindToDevice: "eth0", Mark: 0x5601}); err == nil {
		t.Fatal("eth0 must be rejected")
	}
	if len(f.sets) != 0 {
		t.Fatalf("nothing may be set: %v", f.sets)
	}
}

// 绑定参数（设备 + 源地址 + mark）必须原样到达 socket 层。
func TestFakeDialerRecordsOptions(t *testing.T) {
	f := NewFakeDialer()
	f.Result("1.1.1.1:443", nil, errors.New("boom"))
	if _, err := f.DialContext(context.Background(), "tcp", "1.1.1.1:443",
		DialOptions{BindToDevice: "fnv-wg2", Mark: 0x5602}); err == nil {
		t.Fatal("expected the programmed error")
	}
	got := f.LastOptions()
	if f.Calls() != 1 || got.BindToDevice != "fnv-wg2" || got.Mark != 0x5602 {
		t.Fatalf("calls=%d opts=%+v", f.Calls(), got)
	}
}

// LiveDialer 在拨号前就拒绝非法输入（不建 socket、不产生任何副作用）。
// 这两条在**无 CAP_NET_RAW/无 CAP_NET_ADMIN** 的机器上也能跑。
func TestLiveDialerRejectsBadInputsBeforeDialing(t *testing.T) {
	ctx := context.Background()
	d := LiveDialer{Timeout: time.Second}
	if _, err := d.DialContext(ctx, "tcp", "1.1.1.1:443", DialOptions{BindToDevice: "eth0", Mark: 0x5601}); err == nil {
		t.Fatal("invalid bind device must be rejected before dialing")
	}
	if _, err := d.DialContext(ctx, "tcp", "1.1.1.1:443", DialOptions{BindToDevice: "fnv-wg1"}); !errors.Is(err, ErrProbeMarkUnset) {
		t.Fatalf("mark=0 must be rejected with ErrProbeMarkUnset, got %v", err)
	}
}
