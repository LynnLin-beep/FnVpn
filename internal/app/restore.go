package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/exec"
	"github.com/LynnLin-beep/FnVpn/internal/secrets"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// restoreDelay 给网络与文件系统一点时间就绪（unit 是 After=network-online，
// 但 fnOS 的应用启停时序不完全等价于 systemd 依赖，这里再让 3 秒）。
const restoreDelay = 3 * time.Second

// RestoreEnabled 在进程启动时把"启用且允许自启"的实例重新拉起。
//
// 为什么必须有这一步：VPN 接口是**运行时对象**（wg-quick up / openvpn --daemon /
// swanctl --load-conns），NAS 一重启就全部消失。`profiles.autostart` 这一列从 P1 起
// 就存在却从未被读取，于是重启后表现为"面板说已启用、实际一条隧道都没有"。
//
// 安全与边界：
//   - 只在 live 模式执行（DryRun 下不产生任何副作用）；
//   - 逐个实例独立处理：任何一个失败只记 warn + 事件，绝不阻断其它实例或服务启动；
//   - 复用与 API 完全相同的 BuildPlan → Apply 路径（不另写一套渲染逻辑）。
func RestoreEnabled(ctx context.Context, st *store.Store, sealer *secrets.Sealer, applier *control.Applier, ex exec.Executor, logger *slog.Logger) {
	if ex.Mode() != exec.ModeLive {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(restoreDelay):
	}

	profiles, err := st.ListProfiles(ctx)
	if err != nil {
		logger.Warn("restore: 读取实例列表失败", "error", err.Error())
		return
	}
	restored, failed, skipped := 0, 0, 0
	for _, p := range profiles {
		if !p.Enabled || !p.AutoStart {
			skipped++
			continue
		}
		spec, _, err := st.LoadProfileSpec(ctx, p.ID)
		if err != nil {
			failed++
			logger.Warn("restore: 规格不可用，已跳过", "profile_id", p.ID, "error", err.Error())
			continue
		}
		prof := *p // BuildPlan 按值接收（纯函数语义，不改调用方的对象）
		prof.Spec = spec
		// 重启后接口一定不在：把代际归零，让驱动走"首次创建"分支。
		// 否则 WireGuard 会生成 `wg syncconf <iface>`（针对已存在接口的热更新），
		// 而那台接口此刻并不存在 —— apply 必然失败，表现为"重启后实例起不来"。
		prof.Generation = 0
		peers := peersForPlan(ctx, st, sealer, prof.ID, logger)
		plan, err := applier.BuildPlan(prof, peers)
		if err != nil {
			failed++
			logger.Warn("restore: 生成计划失败", "profile_id", p.ID, "error", err.Error())
			continue
		}
		if err := applier.Apply(ctx, plan); err != nil {
			failed++
			logger.Warn("restore: 应用失败（服务继续运行，可在面板里手动重试）",
				"profile_id", p.ID, "error", err.Error())
			continue
		}
		restored++
		logger.Info("restore: 已恢复实例", "profile_id", prof.ID, "protocol", string(prof.Protocol))
	}
	if restored > 0 || failed > 0 {
		logger.Info("restore: 开机重放完成", "restored", restored, "failed", failed, "skipped", skipped)
	}
}

// peersForPlan 读出该实例的对端，并把 PSK 解封成明文（渲染服务端配置需要它）。
//
// 与 API 层的同名逻辑保持同一语义：解不开就**报错跳过**，绝不"当没有 PSK"继续渲染
// —— 那会生成一份缺少 PresharedKey 的服务端配置，表现为"能连上但对端全掉线"。
func peersForPlan(ctx context.Context, st *store.Store, sealer *secrets.Sealer, profileID string, logger *slog.Logger) []domain.Peer {
	rows, err := st.ListPeers(ctx, profileID)
	if err != nil {
		logger.Warn("restore: 读取对端失败", "profile_id", profileID, "error", err.Error())
		return nil
	}
	peers := make([]domain.Peer, 0, len(rows))
	for _, r := range rows {
		peers = append(peers, *r)
	}
	for i := range peers {
		if peers[i].PresharedKey != "" {
			continue
		}
		_, sealed, err := st.GetPeer(ctx, profileID, peers[i].ID)
		if err != nil || len(sealed) == 0 {
			continue
		}
		if sealer == nil {
			continue
		}
		plain, err := sealer.Open(sealed)
		if err != nil {
			logger.Warn("restore: 解封对端 PSK 失败", "peer_id", peers[i].ID, "error", err.Error())
			continue
		}
		peers[i].PresharedKey = string(plain)
	}
	return peers
}
