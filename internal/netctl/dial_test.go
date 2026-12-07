package netctl

import (
	"context"
	"errors"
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

// 绑定参数必须原样到达 socket 层（假 Dialer 记录它们）。
func TestFakeDialerRecordsOptions(t *testing.T) {
	f := NewFakeDialer()
	f.Result("1.1.1.1:443", nil, errors.New("boom"))
	if _, err := f.DialContext(context.Background(), "tcp", "1.1.1.1:443", DialOptions{BindToDevice: "fnv-wg2"}); err == nil {
		t.Fatal("expected the programmed error")
	}
	if f.Calls() != 1 || f.LastOptions().BindToDevice != "fnv-wg2" {
		t.Fatalf("calls=%d opts=%+v", f.Calls(), f.LastOptions())
	}
}

// BindToDevice 必须拒绝非法接口名，且在 nil conn 上不 panic（防御性：错误而不是崩）。
func TestBindToDeviceRejectsBadNames(t *testing.T) {
	if err := BindToDevice(nil, "fnv-wg1"); err == nil {
		t.Fatal("nil conn must be an error")
	}
	// LiveDialer 对非法接口名在拨号前就拒绝（不建 socket，不产生任何副作用）。
	if _, err := (LiveDialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", "1.1.1.1:443",
		DialOptions{BindToDevice: "eth0"}); err == nil {
		t.Fatal("invalid bind device must be rejected before dialing")
	}
}
