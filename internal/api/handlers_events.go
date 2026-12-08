package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// defaultEventLimit 是一次事件查询的默认条数（store 会把 >500 的请求压到 200）。
const defaultEventLimit = 200

// sseInterval 是 SSE 心跳间隔。P1 只推"实例数量"这种轻量摘要：
// 事件流本身用 /events 增量轮询，SSE 只负责让 UI 知道"后台还活着、状态可能变了"。
const sseInterval = 5 * time.Second

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	since := int64(0)
	if v := r.URL.Query().Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			WriteErr(w, http.StatusBadRequest, "BAD_QUERY", "since 必须是非负整数", "")
			return
		}
		since = n
	}
	limit := defaultEventLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			WriteErr(w, http.StatusBadRequest, "BAD_QUERY", "limit 必须是正整数", "")
			return
		}
		limit = n
	}
	evs, err := s.d.Store.ListEvents(r.Context(), since, limit)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取事件失败")
		return
	}
	// 空结果也要序列化成 []（而不是 null）：前端直接 for-of，null 会炸。
	out := make([]eventView, 0, len(evs))
	for _, e := range evs {
		out = append(out, eventViewOf(e))
	}
	WriteJSON(w, http.StatusOK, map[string]any{"events": out})
}

// eventView 是事件对外的稳定形状（snake_case）。
//
// 为什么不直接序列化 store.Event：它的字段没有任何 json tag，序列化出来是
// ID/At/Kind 这样的 PascalCase，前端 TS 会写成 `e.Kind` 这种一看就不像 API 的类型，
// 而且改一次 store 字段就会静默改一次 API 契约。这里显式映射，把契约钉在本层。
type eventView struct {
	ID        int64     `json:"id"`
	At        time.Time `json:"at"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	ProfileID string    `json:"profile_id,omitempty"`
	PeerID    string    `json:"peer_id,omitempty"`
	PolicyID  string    `json:"policy_id,omitempty"`
	Message   string    `json:"message"`
	Detail    string    `json:"detail,omitempty"`
	Actor     string    `json:"actor,omitempty"`
}

func eventViewOf(e store.Event) eventView {
	return eventView{
		ID: e.ID, At: e.At.UTC(), Kind: e.Kind, Severity: e.Severity,
		ProfileID: e.ProfileID, PeerID: e.PeerID, PolicyID: e.PolicyID,
		Message: e.Message, Detail: e.Detail, Actor: e.Actor,
	}
}

// handleSSE 推状态心跳。
//
// 先发一帧再进心跳：否则浏览器要等第一个 tick 才有任何数据，连接看起来像"卡住"。
// 断开判定只依赖 r.Context().Done()（客户端关页面 / 代理超时都会取消它）。
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		WriteErr(w, http.StatusInternalServerError, "SSE_UNSUPPORTED", "该响应不支持流式", "")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	emit := func() bool {
		list, err := s.d.Store.ListProfiles(r.Context())
		if err != nil {
			// 200 已经发出，无法再改成错误码：结束流让前端重连。
			return false
		}
		if _, err := fmt.Fprintf(w, "event: snapshot\ndata: {\"profiles\":%d}\n\n", len(list)); err != nil {
			return false
		}
		fl.Flush()
		return true
	}
	if !emit() {
		return
	}
	tick := time.NewTicker(sseInterval)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if !emit() {
				return
			}
		}
	}
}
