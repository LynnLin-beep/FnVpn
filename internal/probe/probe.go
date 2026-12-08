// Package probe 是「现状观测」层：它只读地询问系统当前状态（目前是 WireGuard 接口与对端），
// 不产生任何副作用。
//
// 观测与「推断」必须分开：上层 UI 要能区分三种情况——
//  1. 观测到存在（Present=true）；
//  2. 观测到不存在（Present=false 且 Unobserved=false）；
//  3. 根本没拿到真实观测（Unobserved=true，通常发生在 DryRun 未注入输出时）。
//
// 混用第 2、3 种会让 UI 把「我们没看」说成「它没有」，这是本项目明确禁止的撒谎。
package probe

import "time"

// PeerStatus 是单个 WireGuard 对端的观测结果。
type PeerStatus struct {
	PublicKey       string    `json:"public_key"`
	Endpoint        string    `json:"endpoint"`
	LatestHandshake time.Time `json:"latest_handshake"`
	RxBytes         int64     `json:"rx_bytes"`
	TxBytes         int64     `json:"tx_bytes"`
	AllowedIPs      []string  `json:"allowed_ips"`
}

// Status 是一次探针采集的结果。
type Status struct {
	Simulated   bool      `json:"simulated"`
	CollectedAt time.Time `json:"collected_at"`
	Iface       string    `json:"iface"`
	// Present 表示「本次观测里该接口存在」。
	Present bool `json:"present"`
	// Unobserved 表示「我们没有拿到真实观测」，而不是「接口不存在」。
	//
	// 只有当执行器处于 DryRun 且命令未注入任何输出时才会置位：DryRun.Run 那时返回
	// 空 Stdout + ExitCode 0，与「接口真的不存在」在**数据上不可区分**。这种情况下
	// 上层必须显示「未观测/模拟」，不得显示「隧道不存在」。置位时 Present 恒为 false。
	Unobserved bool         `json:"unobserved"`
	Peers      []PeerStatus `json:"peers"`
	// Raw 预留给上层排障。**当前恒为空**：`wg show … dump` 的 interface 行含服务端私钥，
	// 把它原样塞进 Status 会被审计日志/API 响应带出去。
	Raw string `json:"raw,omitempty"`
}
