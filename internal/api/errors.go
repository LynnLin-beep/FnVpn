package api

import (
	"encoding/json"
	"net/http"
)

type errBody struct {
	Error errDetail `json:"error"`
}

type errDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	// Detail 是**排障用的观测**（argv、期望 vs 实际、被拒绝的 risks 列表…），
	// 与 Hint 分工明确：Hint 说"你该做什么"，Detail 说"我们看到了什么"。
	// 两者分开是因为 Hint 会被 UI 直接展示成操作建议，塞进一段内核输出就没人读得懂。
	Detail  string   `json:"detail,omitempty"`
	Risks   []string `json:"risks,omitempty"` // 仅 RULE_RISKS_PRESENT 填充（结构化，便于 UI 逐条列）
	TraceID string   `json:"trace_id,omitempty"`
}

func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func WriteErr(w http.ResponseWriter, status int, code, msg, hint string) {
	WriteJSON(w, status, errBody{Error: errDetail{Code: code, Message: msg, Hint: hint, TraceID: traceID(w)}})
}
