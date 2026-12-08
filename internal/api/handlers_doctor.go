package api

import (
	"net/http"

	"github.com/LynnLin-beep/FnVpn/internal/doctor"
)

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	// DoctorEnv 由 app.Build 按实际配置派生（管理端口取 Listen 的端口部分、数据目录取
	// data_dir）。没注入时保持旧行为：用默认环境，避免 doctor 因为"少了一个字段"而拒跑。
	env := s.d.DoctorEnv
	if env.ManagePort == "" && env.DataDir == "" && env.WgBinary == "" && env.TunPath == "" {
		env = doctor.DefaultEnv()
	}
	rep := doctor.Run(r.Context(), s.d.Exec, env)
	WriteJSON(w, http.StatusOK, rep)
}
