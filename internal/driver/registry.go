package driver

import (
	"sort"
	"sync"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// registry 是进程内驱动注册表。协议 → 驱动，一个协议只能有一个驱动。
// 读多写少（写只发生在 init），用 RWMutex 保护。
var (
	mu       sync.RWMutex
	registry = map[domain.Protocol]Driver{}
)

// Register 注册驱动。重复注册同一协议会覆盖前者——驱动只应在 init 里自注册，
// 覆盖语义让测试可以替换成假驱动而不必清表。
func Register(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	registry[d.Protocol()] = d
}

// Get 返回该协议的驱动。ok=false 表示没有驱动注册（调用方必须报错，
// 不能用 nil 驱动继续渲染）。
func Get(p domain.Protocol) (Driver, bool) {
	mu.RLock()
	defer mu.RUnlock()
	d, ok := registry[p]
	return d, ok
}

// Protocols 返回已注册协议，**按名字排序**：map 迭代无序，而调用方
// （doctor 体检、API 能力声明）需要稳定输出，否则每次重启报告顺序都不同。
func Protocols() []domain.Protocol {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]domain.Protocol, 0, len(registry))
	for p := range registry {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
