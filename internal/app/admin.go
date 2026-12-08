package app

import (
	"context"
	"fmt"

	"github.com/LynnLin-beep/FnVpn/internal/auth"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// ResetAdminPassword 生成新的随机管理员口令，覆盖库里的哈希，并把明文返回给调用方。
//
// 这是"安装完就能用"的关键一步：fpk 安装钩子以 root 运行时调用它，
// 把口令写进应用中心可见的日志（TRIM_TEMP_LOGFILE），用户装完即可登录，
// 不必再去翻 journalctl。
//
// 与 ensureAdminPassword 的分工：
//   - ensureAdminPassword：服务启动时**首次**引导，已有哈希绝不覆盖；
//   - ResetAdminPassword：显式重置（安装期或管理员忘记口令时），一定会覆盖。
//
// 明文只经返回值交给调用方，函数本身不打印、不落盘、不进日志。
func ResetAdminPassword(ctx context.Context, st *store.Store) (string, error) {
	pw, err := randomPassword(randomPasswordLen)
	if err != nil {
		return "", fmt.Errorf("app: 生成管理员口令失败: %w", err)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", fmt.Errorf("app: 计算口令哈希失败: %w", err)
	}
	if err := st.SetSetting(ctx, settingAdminPasswordHash, hash); err != nil {
		return "", fmt.Errorf("app: 保存管理员口令哈希失败: %w", err)
	}
	return pw, nil
}
