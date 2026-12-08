package api

// 策略路由的 API 面（Task 15 的下半部分）。
//
// 与 spec §11 的**唯一**偏差是 R3（全局裁定）：规则集是**全局单一产物**（一张
// `inet fnosvpn` 表覆盖所有策略），所以"改一条策略"不能对应"装载一次规则集"——
// 逐策略 apply 会制造一组不一致的中间态。于是变更走两步：
//
//	PATCH/POST /policies  →  只改库，返回新的 plan_hash（pending: true）
//	POST /routing/apply {plan_hash}  →  一次性装载全量规则集
//
// `plan_hash` 与 profiles 的 plan→apply 语义完全一致：用户看到的是 A，执行的必须是 A。
// 这套接口的稳定错误码就是 T17（Web）要按分支处理的契约，见文件末尾的清单。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/control"
	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/driver/wireguard"
	"github.com/LynnLin-beep/FnVpn/internal/netctl"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// RoutingControl 是 API 需要的**最小**路由能力集（生产实现是 *routing.Engine）。
//
// 为什么是接口而不是具体类型：API 的单测不需要 SQLite、不需要真装载、不需要探测——
// 注入一个假实现就能把"错误码映射 / plan_hash 校验 / 只读权限"这几条契约钉死，
// 而这些恰是 Web 端最容易踩的地方。装配层（T16）在 app.Build 里注入真实引擎。
type RoutingControl interface {
	State(ctx context.Context) (routing.State, error)
	// Plan 的 override 非 nil 时表示"在内存里合并这条策略再编译"（预览未保存的改动）。
	// 传 nil = 按库内现状编译。
	Plan(ctx context.Context, override *policy.Policy) (routing.Preview, error)
	ApplyPlan(ctx context.Context, planHash string) (routing.Result, error)
	Rollback(ctx context.Context) (routing.Result, error)
}

// routingAvailable 是所有路由端点的统一前置：未装配就 503，而不是 404/500。
//
// 为什么是 503 而不是"当作没这条路由"：`Deps.Routing=nil` 的合法成因只有一个
// （P0/P1 的装配路径、或单测只关心 profiles），此时用户看到 404 会以为"这个版本没有
// 策略路由功能"或"路径写错了"；503 + ROUTING_UNAVAILABLE 才能说清"功能在、没装好"。
func (s *Server) routingAvailable(w http.ResponseWriter) bool {
	if s.d.Routing == nil {
		WriteErr(w, http.StatusServiceUnavailable, "ROUTING_UNAVAILABLE",
			"策略路由功能未装配", "服务端未注入路由引擎（Deps.Routing=nil）")
		return false
	}
	return true
}

// handleRoutingState 返回只读观测面（GET /routing/state）。
//
// 只经 requireSession：这是纯读接口（不写盘、不跑命令、不改库），而且排障时
// 最需要它的恰恰是**只读会话**——把只读用户挡在外面等于让他们只能看到一个"可能是
// 陈旧的"界面。
//
// 观测语义（硬约束 1，不许撒谎）：`observed` 只是"至少有一项真采集"，逐项标记
// （rules_observed / counters_observed / main_routes_observed / risks_observed）才是
// 判据；未观测的项逐条进 problems 并带原因。**未观测 ≠ 通过，未观测 ≠ 不存在。**
func (s *Server) handleRoutingState(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	st, err := s.d.Routing.State(r.Context())
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STATE_FAILED", "读取路由状态失败")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"observed":             st.Observed,
		"rules_observed":       st.RulesObserved,
		"counters_observed":    st.CountersObserved,
		"main_routes_observed": st.MainRoutesObserved,
		"risks":                st.Risks,
		"risks_observed":       st.RisksObserved,
		"problems":             st.Problems,
		"generation":           st.Generation,
		"reloads":              st.Reloads,
		"last_hash":            st.LastHash,
		"last_loaded_at":       st.LastLoadedAt,
		"mark":                 st.Mark,
		"guard": map[string]any{
			"prefixes":    prefixStrings(st.Guard.Prefixes),
			"port":        st.Guard.Port,
			"local_cidrs": prefixStrings(st.Guard.LocalCIDRs),
		},
		"hop_kinds": hopKindView(st.HopKinds),
		"tunnels":   tunnelViews(st.Tunnels),
		"policies":  policyStateViews(st.Policies),
		"rules":     ruleViews(st.Rules),
		"routes":    routeViews(st.Routes),
		"counters":  counterViews(st.Counters),
		"iface":     ifaceViews(st.Iface),
		"checks":    checkViews(st.Checks),
	})
}

// routingApplyReq 是 apply 的请求体：**只有** plan_hash。
//
// 刻意不接受"顺便带一份策略"：那会让 apply 变成又一条改库通道，两步语义立刻失效。
type routingApplyReq struct {
	PlanHash string `json:"plan_hash"`
}

// handleRoutingPreview 是**全局**预览（POST /routing/preview，无请求体）。
//
// 为什么需要这条端点（审查 F1）：策略页在没有打开编辑器（没有 form、没有 policy id）时，
// 也必须有一份"可应用的 plan_hash"。此前只有 `POST /policies/{id}/preview`（要 id）
// 与列表顶层的 plan_hash（只读、无法刷新），于是一旦 apply 报 `409 PLAN_STALE`，
// 页面没有任何合法手段重新取哈希 —— "自动重新预览"在无 form 时根本做不到，是死路。
//
// 语义与 `POST /policies/{id}/preview` **完全同源**（同一个 RoutingControl.Plan，
// override=nil 即"库里的全量规则集"），只是不绑定单条策略：
//   - 不落盘、不装载、不改库（因此与 /profiles/{id}/plan 同级：只需会话，不需 CSRF）；
//   - 返回 `hash`（可直接交给 /routing/apply）、`rule_count`、`tunnels[]`、`ops[]`、`warnings[]`；
//   - 算不出计划时 422 PLAN_FAILED（detail 说明原因），站点冲突时回 issues。
//
// 二进制/路径细节：`hash` 与 apply 校验的是**同一份** pd 的哈希（同一个 Plan 实现），
// 所以"预览 → 应用"不会因为两条端点各算一套而必然过期。
func (s *Server) handleRoutingPreview(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	pv, err := s.d.Routing.Plan(ctx, nil)
	if err != nil {
		if errors.Is(err, routing.ErrSiteConflict) {
			if peers, perr := s.allPeers(ctx); perr == nil {
				writeIssues(w, http.StatusUnprocessableEntity, routing.SiteConflictIssues(peers, s.guard(ctx).Local))
				return
			}
		}
		WriteErrDetail(w, http.StatusUnprocessableEntity, "PLAN_FAILED",
			"无法生成规则集计划", "见 detail；通常是某条策略命中了管理面或字段非法",
			safeErr(err))
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		// 键名是 `hash`（与 /profiles/{id}/plan 一致）：它就是要交给 apply 的那一份。
		"hash":       pv.PlanHash,
		"rule_count": len(pv.Ruleset.MarkOut) + len(pv.Ruleset.MarkPre),
		"tunnels":    previewTunnels(pv.Ruleset),
		"ops":        opTexts(pv.Ops),
		"warnings":   redactIssues(pv.Warnings),
	})
}

// handleRoutingApply 装载全量规则集（POST /routing/apply）。
//
// 错误码是硬约束（T17 按它分支）：PLAN_STALE / RULE_RISKS_PRESENT / STATE_UNOBSERVED /
// ROLLBACK_FAILED / ROUTE_VERIFY_FAILED / S2S_CIDR_CONFLICT / SWITCH_SLOW。
func (s *Server) handleRoutingApply(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	var req routingApplyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return
	}
	if strings.TrimSpace(req.PlanHash) == "" {
		WriteErr(w, http.StatusBadRequest, "PLAN_HASH_REQUIRED", "缺少 plan_hash",
			"先 POST /policies/preview 取 plan_hash，再 apply")
		return
	}
	ctx := r.Context()
	res, err := s.d.Routing.ApplyPlan(ctx, req.PlanHash)
	if err != nil {
		s.writeRoutingErr(w, r, err, res, "")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "routing.applied", Severity: "audit",
		Message: "装载规则集", Detail: fmt.Sprintf("hash=%s generation=%d ops=%d",
			shortHash(res.PlanHash), res.Generation, res.Ops), Actor: s.clientIP(r)})
	WriteJSON(w, http.StatusOK, map[string]any{
		"plan_hash": res.PlanHash, "generation": res.Generation,
		"loaded": res.Loaded, "skipped": res.Skipped, "ops": res.Ops,
		"rolled_back": res.RolledBack, "risks": res.Risks,
		"checks": checkViews(res.VChecks), "warnings": res.Warnings, "notes": res.Notes,
	})
}

// handleRoutingRollback 回到上一代规则集（POST /routing/rollback）。
func (s *Server) handleRoutingRollback(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	res, err := s.d.Routing.Rollback(ctx)
	if err != nil {
		s.writeRoutingErr(w, r, err, res, "")
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "routing.rolled_back", Severity: "audit",
		Message: "回滚规则集到上一代", Detail: fmt.Sprintf("hash=%s generation=%d",
			shortHash(res.PlanHash), res.Generation), Actor: s.clientIP(r)})
	WriteJSON(w, http.StatusOK, map[string]any{
		"plan_hash": res.PlanHash, "generation": res.Generation, "loaded": res.Loaded,
		"ops": res.Ops, "risks": res.Risks, "checks": checkViews(res.VChecks),
		"warnings": res.Warnings, "notes": res.Notes,
	})
}

// routeVerifyProbe 是路由自检用的探测地址（与引擎装载自检同源，避免两处不同结论）。
var routeVerifyProbe = netip.MustParseAddr("1.1.1.1")

// handleRouteVerify 断言"该实例的 fwmark 真的把流量送进自己的隧道"（GET
// /profiles/{id}/route-verify）。
//
// 判据来自内核本身（`ip -4 route get`），不是"看规则集里写没写"：规则集写对了但
// 没生效（掩码写错、被别人的同名表覆盖、表里没有默认路由）只有内核能回答。
//
// 三种结果**必须分开**（硬约束 1）：
//   - 通过 → 200 + observed:true；
//   - 不通过 → 502 ROUTE_VERIFY_FAILED（detail 带 argv / 期望 / 实际）；
//   - 没测成 → 200 + observed:false（DryRun 未注入输出、或命令跑不起来）。
//     "没测成"绝不能报成"通过"，但也不该报成"失败"——那会把每次 dry-run 都判红。
func (s *Server) handleRouteVerify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.loadProfile(r)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取实例失败")
		return
	}
	iface := p.Iface
	if iface == "" && p.TableID > 0 {
		iface = wireguard.IfaceName(p.TableID)
	}
	mark := p.Mark
	if mark == 0 && p.TableID > 0 {
		mark = domain.MarkFor(p.TableID)
	}
	if iface == "" || mark == 0 {
		WriteErr(w, http.StatusUnprocessableEntity, "TUNNEL_NOT_ALLOCATED",
			"该实例还没有分配隧道编号，无法自检", "先成功应用一次变更（会分配 idx / 接口名）")
		return
	}
	argv := fmt.Sprintf("ip -4 route get %s mark %s", routeVerifyProbe, policy.MarkString(mark))
	chk, err := netctl.VerifyRoute(ctx, s.d.Exec, routeVerifyProbe, mark, iface)
	if err != nil {
		if errors.Is(err, netctl.ErrRouteVerifyFailed) {
			detail := fmt.Sprintf("argv: %s；期望 dev %s；实际 dev %s table %d；raw: %s",
				argv, iface, orDash(chk.Iface), chk.Table, orDash(chk.Raw))
			WriteErrDetail(w, http.StatusBadGateway, "ROUTE_VERIFY_FAILED",
				"路由自检不通过：带该标记的流量没有走预期隧道", "确认规则集已 apply，且隧道接口存在", detail)
			return
		}
		// 命令本身跑不起来（权限/二进制缺失/参数非法）：这是"我们没法测"，不是"测失败"。
		WriteErrDetail(w, http.StatusBadGateway, "ROUTE_VERIFY_UNAVAILABLE",
			"无法执行路由自检", "以 live 模式启动后复查；detail 里是具体命令错误",
			"argv: "+argv+"；error: "+safeErr(err))
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"profile_id": p.ID, "ok": chk.OK, "observed": chk.Observed,
		"iface": iface, "mark": policy.MarkString(mark),
		"probe": routeVerifyProbe.String(), "actual_iface": chk.Iface,
		"table": chk.Table, "raw": chk.Raw, "argv": argv,
	})
}

// writeRoutingErr 是 apply/rollback 的**唯一**错误出口（错误码即 T17 的契约）。
//
// res 只为 risks 列表服务（结构化逐条列出，UI 才能逐项列给用户）；其它分支只用 err。
func (s *Server) writeRoutingErr(w http.ResponseWriter, r *http.Request, err error, res routing.Result, detail string) {
	text := safeErr(err)
	event := func(kind, sev, msg string) {
		_ = s.d.Store.AppendEvent(r.Context(), store.Event{Kind: kind, Severity: sev,
			Message: msg, Detail: text, Actor: s.clientIP(r)})
	}
	switch {
	case errors.Is(err, routing.ErrBusy):
		// 没开始 ≠ 成功：不写 applied/rolled_back 审计（那会让用户以为改完了）。
		WriteErrDetail(w, http.StatusConflict, "ROUTING_BUSY",
			"另一个规则集变更正在进行，本次未执行", "稍后重试（单飞：同一时刻只允许一次装载）", text)
	case errors.Is(err, routing.ErrPlanStale), errors.Is(err, control.ErrPlanStale):
		event("routing.apply_rejected", "warn", "规则集已变化，apply 被拒绝（plan_hash 过期）")
		WriteErrDetail(w, http.StatusConflict, "PLAN_STALE", "规则集已变化，计划已过期",
			"重新预览（POST /policies/preview）后再 apply", text)
	case errors.Is(err, netctl.ErrRisksPresent), errors.Is(err, routing.ErrBlockingRisks):
		// fail-closed：一份"凑出来的基线"不是回滚依据，宁可拒绝也不带病装载。
		risks := res.Risks
		if len(risks) == 0 {
			risks = []string{text}
		}
		event("routing.apply_rejected", "error", "现状快照有已知缺口，拒绝装载")
		WriteJSON(w, http.StatusConflict, errBody{Error: errDetail{
			Code: "RULE_RISKS_PRESENT", Message: "现状快照有已知缺口，拒绝装载规则集",
			Hint: "先修复下面这些问题（通常是权限/命令不可用）再重试", Detail: text,
			Risks: risks, TraceID: traceID(w),
		}})
	case errors.Is(err, netctl.ErrStateUnobserved):
		event("routing.apply_rejected", "error", "读不到现状，拒绝装载")
		WriteErrDetail(w, http.StatusConflict, "STATE_UNOBSERVED",
			"读不到现有路由状态，拒绝在未知状态上叠加变更",
			"确认 `ip -4 -j rule show` / `nft list table inet fnosvpn` 可用后重试", text)
	case errors.Is(err, netctl.ErrRollbackFailed):
		// 内核处于**未知状态**：必须说"需要人工介入"，绝不说"已回滚"。
		event("routing.rollback_failed", "error", "装载失败且回滚失败，内核状态未知")
		WriteErrDetail(w, http.StatusBadGateway, "ROLLBACK_FAILED",
			"装载失败且回滚失败，内核处于未知状态", "需要人工介入：按 detail 检查 nft/ip 状态", text)
	case errors.Is(err, netctl.ErrRouteVerifyFailed):
		event("routing.route_verify_failed", "error", "路由自检不通过")
		WriteErrDetail(w, http.StatusBadGateway, "ROUTE_VERIFY_FAILED",
			"路由自检不通过：规则集已装载但内核路由决策不符合预期",
			"检查 fwmark 掩码与路由表；detail 里是 argv / 期望 / 实际", text)
	case errors.Is(err, routing.ErrSiteConflict):
		event("routing.apply_rejected", "error", "站点网段冲突，拒绝装载")
		WriteErrDetail(w, http.StatusConflict, "S2S_CIDR_CONFLICT",
			"站点到站点的网段冲突，拒绝装载", "改掉冲突的远端网段后重试", text)
	case errors.Is(err, routing.ErrBudgetExceeded):
		event("routing.switch_slow", "warn", "切换超出预算")
		WriteErrDetail(w, http.StatusConflict, "SWITCH_SLOW",
			"切换耗时超出预算（5s SLO）", "见 detail；若 Loaded=true 则内核已一致", text)
	case errors.Is(err, routing.ErrNoPreviousGeneration):
		WriteErrDetail(w, http.StatusConflict, "NO_PREVIOUS_RULESET",
			"没有可回滚的上一代规则集", "回滚只撤销上一次装载；重启后历史清空，请直接改配置再 apply", text)
	case errors.Is(err, netctl.ErrLoadFailed):
		event("routing.apply_failed", "error", "规则集装载失败（已按快照回滚）")
		WriteErrDetail(w, http.StatusBadGateway, "RULESET_LOAD_FAILED",
			"规则集装载失败", "见 detail；netctl 已按变更前快照回滚", text)
	default:
		event("routing.apply_failed", "error", "路由操作失败")
		WriteErrDetail(w, http.StatusBadGateway, "ROUTING_FAILED", "路由操作失败", "见 detail", text)
	}
}

// WriteErrDetail 是 WriteErr 的"带观测细节"版本（detail 只放非敏感内容）。
func WriteErrDetail(w http.ResponseWriter, status int, code, msg, hint, detail string) {
	WriteJSON(w, status, errBody{Error: errDetail{
		Code: code, Message: msg, Hint: hint, Detail: detail, TraceID: traceID(w),
	}})
}

// ---------- 观测视图 ----------
//
// 视图层显式映射（不直接序列化 engine 的内部结构）：契约钉在 API 层，
// 引擎内部字段改名不会静默改一次 API。

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "（未解析出）"
	}
	return s
}

func hopKindView(in map[string]policy.HopKind) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = string(v)
	}
	return out
}

func tunnelViews(in []routing.TunnelState) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, t := range in {
		out = append(out, map[string]any{
			"profile_id": t.ProfileID, "iface": t.Iface, "idx": t.Idx,
			"mark": policy.MarkString(t.Mark), "table": t.Table, "prio": t.Prio,
			"health": t.Health, "active": t.Active,
		})
	}
	return out
}

func policyStateViews(in []routing.PolicyState) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, p := range in {
		out = append(out, map[string]any{
			"id": p.ID, "name": p.Name, "enabled": p.Enabled,
			"active_hop": p.ActiveHop, "hops": p.Hops, "switchback": p.Switchback,
		})
	}
	return out
}

func ruleViews(in []policy.ExistingRule) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, r := range in {
		to := ""
		if r.HasTo {
			to = r.To.String()
		}
		out = append(out, map[string]any{
			"prio": r.Prio, "table": r.Table, "from_all": r.FromAll,
			"mark": policy.MarkString(r.Mark), "has_mark": r.HasMark,
			"to": to, "has_to": r.HasTo,
		})
	}
	return out
}

func routeViews(in []routing.RouteEntry) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, r := range in {
		out = append(out, map[string]any{"table": r.Table, "dst": r.Dst, "dev": r.Dev})
	}
	return out
}

func counterViews(in []netctl.RuleCounter) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, c := range in {
		out = append(out, map[string]any{
			"comment": c.Comment, "packets": c.Packets, "bytes": c.Bytes,
			"present": c.Present, "handle": c.Handle, "chain": c.Chain,
		})
	}
	return out
}

func ifaceViews(in map[string]netctl.IfaceCounters) map[string]any {
	out := make(map[string]any, len(in))
	for k, c := range in {
		out[k] = map[string]any{"rx_bytes": c.RxBytes, "tx_bytes": c.TxBytes, "observed": c.Observed}
	}
	return out
}

func checkViews(in []netctl.Check) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, c := range in {
		out = append(out, map[string]any{
			"probe": c.Probe.String(), "mark": policy.MarkString(c.Mark),
			"iface": c.Iface, "table": c.Table, "observed": c.Observed, "ok": c.OK,
			"vacuous": c.Vacuous, "checked": c.Checked, "total": c.Total,
			"sampled": c.Sampled, "raw": c.Raw,
		})
	}
	return out
}

// ---------- 与 T17（Web）的契约清单 ----------
//
// 见 task-15to16-report.md 的「给 T17 的接口契约」一节（逐项状态码 + code + 字段）。
// 这里只留一句提示：新增错误码必须先在本文件的 switch 登记，否则前端按 code 分支时会
// 落到默认分支（502 ROUTING_FAILED），症状是"分不清是配置问题还是内核问题"。
