package driver_test

import (
	"testing"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver"
	// blank import 是刻意的：wireguard 驱动的可用性完全依赖它的 init 自注册，
	// 这里模拟"上层只 import 驱动包"的真实接线方式。
	_ "github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
)

// TestWireGuardDriverSelfRegisters 锁定自注册契约：
// import 了 wireguard 包，driver.Get 就必须拿得到驱动。
func TestWireGuardDriverSelfRegisters(t *testing.T) {
	d, ok := driver.Get(domain.ProtoWireGuard)
	if !ok {
		t.Fatal("wireguard driver not registered by init")
	}
	if got := d.Protocol(); got != domain.ProtoWireGuard {
		t.Fatalf("driver protocol = %q, want %q", got, domain.ProtoWireGuard)
	}
}

func TestProtocolsContainsRegistered(t *testing.T) {
	var found bool
	for _, p := range driver.Protocols() {
		if p == domain.ProtoWireGuard {
			found = true
		}
	}
	if !found {
		t.Fatalf("Protocols() missing wireguard: %v", driver.Protocols())
	}
}

// TestProtocolsIsSorted：map 迭代无序，而 doctor/API 需要稳定输出。
func TestProtocolsIsSorted(t *testing.T) {
	got := driver.Protocols()
	for i := 1; i < len(got); i++ {
		if got[i-1] > got[i] {
			t.Fatalf("Protocols() must be sorted, got %v", got)
		}
	}
}

func TestGetUnknownProtocol(t *testing.T) {
	// 用永不存在的协议名：不能拿 openvpn 当"未注册"样本，后续任务会注册它。
	if _, ok := driver.Get(domain.Protocol("no-such-protocol")); ok {
		t.Fatal("unknown protocol must not resolve to a driver")
	}
}
