package api

import (
	"net/http"
	"time"
)

// startedAt 用于计算运行时长（进程级）。
var startedAt = time.Now()

// handleHealthz 是**公开**探针：只回答"这个进程活着、版本是多少、跑了多久"。
//
// 为什么需要它：应用被网关挂在 /app/<name> 下时，白屏可能是
// (a) 网关没通到本进程、(b) 通了但页面资源没加载。有一个无鉴权的纯 JSON 探针，
// 用户打开 <网关前缀>/healthz 就能分辨，不必翻日志。
// 只暴露版本与运行时长：不含路径、口令、隧道或任何凭据。
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"app":      "fnosvpn",
		"version":  s.d.Version,
		"uptime_s": int(time.Since(startedAt).Seconds()),
	})
}
