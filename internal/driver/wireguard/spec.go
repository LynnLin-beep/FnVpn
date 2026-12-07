package wireguard

import (
	"errors"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/driver"
)

// wgDriver 是 WireGuard 协议驱动。P1 只需要 Plan；运行期探测（接口是否存在、
// handshake 时间）属于 P2，届时会以 Probe 方法扩展同一个类型。
type wgDriver struct{}

// New 返回 WireGuard 驱动实例。
func New() driver.Driver { return &wgDriver{} }

// init 自注册：谁 import 了本包，谁就拿到了 wireguard 驱动。
//
// 没有它，上层 `driver.Get(domain.ProtoWireGuard)` 永远返回 ok=false，
// 所有 BuildPlan 都会以 "driver not registered" 失败。注册放在 init 而不是
// main 里，是为了让任何入口（serve / CLI / 测试）都不必记得手工接线。
func init() { driver.Register(New()) }

func (d *wgDriver) Protocol() domain.Protocol { return domain.ProtoWireGuard }

// Plan 在 Task 11 接线（Artifacts 生成 + wg-quick/wg syncconf 命令序列）。
// 本任务只交付注册与渲染层；此处显式报错而不是返回空产物，避免调用方
// 拿到"成功但什么都没写"的计划。
func (d *wgDriver) Plan(_ domain.Profile, _ []domain.Peer) (driver.Artifacts, error) {
	return driver.Artifacts{}, errors.New("wireguard: Plan not wired yet")
}
