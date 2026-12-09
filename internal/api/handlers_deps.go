package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/exec"
)

// depPackages 是允许"一键安装"的依赖包白名单。
//
// **绝不接受客户端传入包名**：那等于把任意 apt 安装能力暴露给网页。
// 需要新依赖时在这里加一行，并且仍然走同一套显式确认。
var depPackages = map[string]string{
	"openvpn":    "openvpn",
	"strongswan": "strongswan",
}

type installDepsReq struct {
	Packages []string `json:"packages"`
}

// handleInstallDeps 在宿主机上安装依赖包（需要会话 + CSRF + 非只读）。
//
// 为什么把"装包"做成接口：fnOS 的 fpk 以 root 运行安装钩子时是可选的，而 OpenVPN /
// IKEv2 需要宿主二进制。用户点一次按钮比让他 SSH 进去敲 apt 现实得多。
//
// 安全边界：
//   - 包名必须在白名单内（不接受任意输入）；
//   - dry-run 模式直接拒绝（模拟模式不该改宿主机）；
//   - 命令固定为 `apt-get install -y <pkgs>`，不经 shell。
func (s *Server) handleInstallDeps(w http.ResponseWriter, r *http.Request) {
	if s.d.DryRun {
		WriteErr(w, http.StatusConflict, "DRY_RUN", "模拟模式下不会修改宿主机", "请切换到 live 模式后再试")
		return
	}
	var req installDepsReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	if len(req.Packages) == 0 {
		WriteErr(w, http.StatusBadRequest, "PACKAGES_REQUIRED", "请选择要安装的依赖", "")
		return
	}
	var pkgs []string
	seen := map[string]bool{}
	for _, name := range req.Packages {
		pkg, ok := depPackages[name]
		if !ok {
			WriteErr(w, http.StatusUnprocessableEntity, "PACKAGE_NOT_ALLOWED", "不在允许安装的依赖列表里", "可选：openvpn、strongswan")
			return
		}
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		pkgs = append(pkgs, pkg)
	}
	// 非交互 + 保留现有配置：dpkg 在服务进程里**没有 stdin**，一旦弹 conffile 提示
	// 就会一直等到 5 分钟超时，用户只会看到"安装失败"。这两个选项把它压成确定行为。
	argv := append([]string{
		"/usr/bin/apt-get", "install", "-y",
		"-o", "Dpkg::Options::=--force-confold",
		"-o", "Dpkg::Options::=--force-confdef",
	}, pkgs...)
	res, err := s.d.Exec.Run(r.Context(), exec.Command{
		Argv:    argv,
		Env:     []string{"DEBIAN_FRONTEND=noninteractive"},
		Timeout: 5 * time.Minute,
	})
	if err != nil {
		s.logr.Warn("install deps: exec failed", "error", err.Error())
		WriteErr(w, http.StatusInternalServerError, "INSTALL_FAILED", "安装依赖失败", "查看服务日志")
		return
	}
	if res.ExitCode != 0 {
		s.logr.Warn("install deps: non-zero exit", "code", res.ExitCode, "stderr_len", len(res.Stderr))
		WriteErr(w, http.StatusInternalServerError, "INSTALL_FAILED", "安装依赖失败",
			"apt-get 返回非零；请确认 NAS 能联网（apt update 是否可用）")
		return
	}
	s.logr.Info("install deps: ok", "packages", pkgs)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "installed": pkgs})
}
