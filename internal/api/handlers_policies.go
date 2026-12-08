package api

// 策略（policies）的 CRUD 与预览（Task 15 的上半部分）。
//
// 语义要点（全局裁定 R3）：**改库不等于生效**。POST/PATCH/DELETE 只改库并返回
// 新的 `plan_hash`（`pending: true`）；把规则集真正装载进内核是
// `POST /api/v1/routing/apply {plan_hash}` 的事。规则集是**全局单一产物**（一张
// `inet fnosvpn` 表覆盖所有策略），逐策略 apply 会制造一组不一致的中间态。
//
// 为什么创建时就预览：规则集是全局产物，用户改完一条策略最想知道的是"这次会动哪些
// 规则"。把预览做成写响应的一部分，UI 就不必再点一次；而 plan_hash 也能当场
// 交给"应用"按钮（两步语义不变）。

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
	"github.com/LynnLin-beep/FnVpn/internal/policy"
	"github.com/LynnLin-beep/FnVpn/internal/routing"
	"github.com/LynnLin-beep/FnVpn/internal/store"
)

// policyIDRe 是策略 ID 的形状，与 profile ID **同一条正则**。
//
// 为什么必须同形：策略 ID 会被拼进 nft 集合名（`fnv_dst_<policyID>`）与规则注释，
// 而 nft 的集合名是裸标识符（空格/斜杠就能改掉整条规则）。ID 由我们自己生成，
// 但读回来的一行也可能是被改过的库 —— 所以在写路径上再校验一次形状。
var policyIDRe = regexp.MustCompile(`^pol_[a-z0-9]{8,16}$`)

// maxPreviewNftLines 是预览里回显的 nft 文本行数上限。
//
// 只回前 N 行：正文可能上百行，而用户要的是"这段长什么样"。完整文本不进响应，
// 但 `nft_bytes` 与 `plan_hash` 让它能判断"我看到的这段是不是全部"。
const maxPreviewNftLines = 20

// 这些网段属于"部署环境"，放在 settings 而不是 config.toml：改一次不必走配置下发流程，
// 又能被 Doctor、守卫与冲突校验读到**同一份**（键名的唯一来源是 store 里的常量）。
const settingLocalCIDRs = store.SettingLocalCIDRs

// newPolicyID 生成 12 字符的策略 ID（`pol_` + 8 个十六进制字符）。
func newPolicyID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "pol_" + hex.EncodeToString(b), nil
}

// localCIDRs 读本机 LAN 网段（守卫的**源**维度前提）。
//
// 读不到（settings 里没有）返回 nil：守卫的源维度不参与判定，但 CheckClassifier 会给
// "按源分类却没配网段"补 POLICY_SRC_GUARD_UNAVAILABLE 告警 —— 静默放行等于谎报
// "已检查"。非法项由 domain.ParsePrefixList 丢掉，Doctor 的 routing-lan-cidrs 会提示。
func (s *Server) localCIDRs(ctx context.Context) []netip.Prefix {
	raw, err := s.d.Store.GetSetting(ctx, settingLocalCIDRs)
	if err != nil {
		return nil
	}
	ps, _ := domain.ParsePrefixList(raw)
	return ps
}

// policyGuard 是"守卫输入"的三元组，按需构造 policy.Guard。
//
// 为什么包一层而不是直接持有 policy.Guard：Guard 的构造要做前缀归并，而每个请求的
// local CIDRs 可能不同（settings 改了）；缓存一份就有"改了 settings 但校验还用旧网段"的缝。
type policyGuard struct {
	Addrs []netip.Prefix
	Port  uint16
	Local []netip.Prefix
}

// CheckClassifier 用与编译期**同一个** policy.NewGuard 判定分类条件。
func (g policyGuard) CheckClassifier(c policy.Classifier) []domain.Issue {
	return policy.NewGuard(g.Addrs, g.Port, g.Local).CheckClassifier(c)
}

// guard 构造管理面守卫的输入（与编译期、Doctor、装配层同源）。
func (s *Server) guard(ctx context.Context) policyGuard {
	return policyGuard{Addrs: s.d.GuardAddrs, Port: s.d.GuardPort, Local: s.localCIDRs(ctx)}
}

// allPeers 取**全部** profile 的对端（跨 profile 聚合）。
//
// 站点冲突检查必须要它：两个 profile 各宣告同一远端网段时，冲突在单个 profile 的
// peers 里根本看不见（C1）。
func (s *Server) allPeers(ctx context.Context) ([]domain.Peer, error) {
	profiles, err := s.d.Store.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.Peer
	for _, p := range profiles {
		peers, err := s.d.Store.ListPeers(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		for _, e := range peers {
			out = append(out, *e)
		}
	}
	return out, nil
}

// policyReq 是策略的**部分更新**请求体。
//
// 为什么全用指针：PATCH 只该改给出的字段（`{"name":"x"}` 不能把 egress 清空）。
// profiles 的 PATCH 是"整体替换 spec"，是因为它有必填字段；策略的候选列表同样有
// "优先级必须从 1 连续"的强约束，但它可以只改名字。
type policyReq struct {
	Name       *string              `json:"name"`
	Enabled    *bool                `json:"enabled"`
	SortOrder  *int                 `json:"sort_order"`
	Match      *policy.Classifier   `json:"match"`
	Egress     *[]policy.EgressHop  `json:"egress"`
	Health     *policy.HealthPolicy `json:"health"`
	Switchback *string              `json:"switchback"`
	OnAllDown  *string              `json:"on_all_down"`
}

// applyTo 把请求里给出的字段合并进 p（未给出的保持原值）。
func (req policyReq) applyTo(p *policy.Policy) {
	if req.Name != nil {
		p.Name = strings.TrimSpace(*req.Name)
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	if req.SortOrder != nil {
		p.SortOrder = *req.SortOrder
	}
	if req.Match != nil {
		p.Match = *req.Match
	}
	if req.Egress != nil {
		p.Egress = *req.Egress
	}
	if req.Health != nil {
		p.Health = req.Health.Normalize()
	}
	if req.Switchback != nil {
		p.Switchback = policy.SwitchbackMode(*req.Switchback)
	}
	if req.OnAllDown != nil {
		p.OnAllDown = *req.OnAllDown
	}
}

// decodeOptionalPolicy 读**可选**请求体：空体（或 EOF）表示"就预览库里这一条"。
//
// 为什么要容忍空体：POST /policies/{id}/preview 最常见用法是"什么都不改，先看看
// 当前规则集会变成什么样"，逼客户端塞一个 {} 只会制造无意义的 400。
func (s *Server) decodeOptionalPolicy(w http.ResponseWriter, r *http.Request, base *policy.Policy) (*policy.Policy, bool) {
	var req policyReq
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req)
	if errors.Is(err, io.EOF) {
		cp := *base
		cp.Health = cp.Health.Normalize()
		return &cp, true
	}
	if err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return nil, false
	}
	cp := *base
	req.applyTo(&cp)
	cp.Health = cp.Health.Normalize()
	return &cp, true
}

// decodePolicy 读请求体并合并到一个基策略上（id=="" 表示创建）。
func (s *Server) decodePolicy(w http.ResponseWriter, r *http.Request, base *policy.Policy) (*policy.Policy, bool) {
	var req policyReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(&req); err != nil {
		WriteErr(w, http.StatusBadRequest, "BAD_JSON", "请求体不是合法 JSON", "")
		return nil, false
	}
	p := policy.Policy{}
	if base != nil {
		p = *base
	} else {
		// 创建时的默认值：启用、自动回切、全断阻断（R1 的安全默认）。
		p.Enabled, p.Switchback = true, policy.SwitchbackAuto
	}
	req.applyTo(&p)
	p.Health = p.Health.Normalize()
	return &p, true
}

// validatePolicyForSave 是保存前的**唯一**校验入口，返回 (status, code, issues)。
//
// 三段顺序不可换（前面的更基础，错在这里就没必要看后面的）：
//  1. 模型校验（policy.Validate）：字段级问题 → 422 + 逐条 issue；
//  2. 管理面守卫（policy.Guard.CheckClassifier）：命中管理面 → 400 +
//     POLICY_MANAGEMENT_CONFLICT（不变量 4 的 API 面，**必须在落库前**跑，
//     否则库里躺着一条永远 apply 不了的策略）；
//  3. 站点冲突（routing.SiteConflictIssues）：跨 profile 的远端网段冲突 → 422。
func (s *Server) validatePolicyForSave(ctx context.Context, p *policy.Policy) (int, string, []domain.Issue) {
	if iss := p.Validate(); domain.HasErrors(iss) {
		return http.StatusUnprocessableEntity, "POLICY_INVALID", iss
	}
	g := s.guard(ctx)
	iss := g.CheckClassifier(p.Match)
	if domain.HasErrors(iss) {
		return http.StatusBadRequest, "POLICY_MANAGEMENT_CONFLICT", iss
	}
	var merged []domain.Issue
	merged = append(merged, iss...) // warning 级（POLICY_CATCH_ALL / SRC_GUARD_UNAVAILABLE）要一起回给用户
	peers, err := s.allPeers(ctx)
	if err != nil {
		return http.StatusInternalServerError, "STORE_ERROR",
			[]domain.Issue{{Field: "", Code: "STORE_ERROR", Severity: domain.SeverityError,
				Message: "读取站点配置失败", Hint: safeErr(err)}}
	}
	if siteIss := routing.SiteConflictIssues(peers, g.Local); domain.HasErrors(siteIss) {
		// 冲突是"当前站点配置"的问题，不是这条策略本身的问题；但保存一条策略会让用户
		// 以为"改了就能生效"，而 apply 必然被拦 —— 所以在保存时就拒绝并指出该改哪里。
		return http.StatusUnprocessableEntity, "S2S_CIDR_CONFLICT", siteIss
	}
	return 0, "", merged
}

// handleCreatePolicy 创建策略（POST /policies）。
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	p, ok := s.decodePolicy(w, r, nil)
	if !ok {
		return
	}
	if status, code, iss := s.validatePolicyForSave(ctx, p); status != 0 {
		writeSaveIssues(w, status, code, iss)
		return
	}
	id, err := newPolicyID()
	if err != nil {
		WriteErr(w, http.StatusInternalServerError, "INTERNAL", "生成策略 ID 失败", "")
		return
	}
	p.ID = id
	if err := s.d.Store.CreatePolicy(ctx, p); err != nil {
		s.writePolicyStoreErr(w, err)
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "policy.created", Severity: "audit",
		PolicyID: p.ID, Message: "新增策略 " + p.Name, Actor: s.clientIP(r)})
	s.writePolicySaved(w, r, p, http.StatusCreated)
}

// handleListPolicies 列出全部策略（GET /policies）。
//
// 顶层带一个 `plan_hash`：所有策略共用一份规则集，所以"待应用的计划"只有一份。
// UI 拿它就能判断"我现在点的应用是不是已经过时"。
func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	list, err := s.d.Store.ListPolicies(ctx)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "读取策略失败")
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, policyView(p))
	}
	resp := map[string]any{"policies": out}
	if pv, perr := s.d.Routing.Plan(ctx, nil); perr == nil {
		resp["plan_hash"] = pv.PlanHash
		resp["pending"] = true
	} else {
		// 计划算不出来不是读失败：把原因作为 warning 回给用户（列表本身仍然有效）。
		resp["issues"] = redactIssues([]domain.Issue{planIssue(perr)})
	}
	WriteJSON(w, http.StatusOK, resp)
}

// handleUpdatePolicy 部分更新策略（PATCH /policies/{id}）。
func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if !policyIDRe.MatchString(id) {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "策略不存在", "")
		return
	}
	cur, err := s.d.Store.GetPolicy(ctx, id)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取策略失败")
		return
	}
	p, ok := s.decodePolicy(w, r, cur)
	if !ok {
		return
	}
	if status, code, iss := s.validatePolicyForSave(ctx, p); status != 0 {
		writeSaveIssues(w, status, code, iss)
		return
	}
	if err := s.d.Store.UpdatePolicy(ctx, p); err != nil {
		s.writePolicyStoreErr(w, err)
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "policy.updated", Severity: "audit",
		PolicyID: p.ID, Message: "修改策略 " + p.Name, Actor: s.clientIP(r)})
	s.writePolicySaved(w, r, p, http.StatusOK)
}

// handleDeletePolicy 删除策略（DELETE /policies/{id}）。
//
// 只删库 + 返回新的 `plan_hash`（`pending: true`）：内核里的规则**还在**，直到用户
// 执行 apply。这不是偷懒——"删了就等于卸载"会制造一条不支持回滚的即时变更通道，
// 而规则集的装载必须始终是一次可回滚的整体事务。
func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if !policyIDRe.MatchString(id) {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "策略不存在", "")
		return
	}
	cur, err := s.d.Store.GetPolicy(ctx, id)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取策略失败")
		return
	}
	if err := s.d.Store.DeletePolicy(ctx, id); err != nil {
		s.writePolicyStoreErr(w, err)
		return
	}
	_ = s.d.Store.AppendEvent(ctx, store.Event{Kind: "policy.deleted", Severity: "audit",
		PolicyID: id, Message: "删除策略 " + cur.Name, Actor: s.clientIP(r)})
	// 204 是删除的标准回执（没有响应体）。但"新的 plan_hash"仍然是 T17 需要的 ——
	// 它放在 **X-Plan-Hash 响应头**里：既不破坏 204 语义，也不逼 UI 再请求一次预览
	// （多一次往返就多一个"看到的是 A、应用的是 B"的窗口）。
	if pv, perr := s.d.Routing.Plan(ctx, nil); perr == nil {
		w.Header().Set("X-Plan-Hash", pv.PlanHash)
	} else {
		w.Header().Set("X-Plan-Failed", "1")
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePreviewNewPolicy 预览"如果这条策略存进去，规则集会变成什么样"（不落盘）。
func (s *Server) handlePreviewNewPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	p, ok := s.decodePolicy(w, r, nil)
	if !ok {
		return
	}
	// 预览不落库，但校验必须与保存同一条路径：否则用户会先看到一份"能过"的预览，
	// 保存时却被拒 —— 那种不一致比不给预览更糟。
	if status, code, iss := s.validatePolicyForSave(ctx, p); status != 0 {
		writeSaveIssues(w, status, code, iss)
		return
	}
	p.ID = "pol_preview0" // 预览用的合成 ID（集合名要拼它；不落库、不参与哈希比对）
	s.writePreviewWith(w, r, p, http.StatusOK)
}

// handlePreviewPolicy 预览指定策略（POST /policies/{id}/preview）。
//
// 注意：规则集是**全局**的，所以这里返回的是"当前全量规则集"的预览，
// 额外带上"这条策略在其中的落点"（是否有 mark 规则、走哪条隧道）。
func (s *Server) handlePreviewPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.routingAvailable(w) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if !policyIDRe.MatchString(id) {
		WriteErr(w, http.StatusNotFound, "NOT_FOUND", "策略不存在", "")
		return
	}
	stored, err := s.d.Store.GetPolicy(ctx, id)
	if err != nil {
		writeMappedErr(w, err, http.StatusInternalServerError, "LOAD_FAILED", "读取策略失败")
		return
	}
	// F5：预览必须包含**未保存的改动**。旧实现只看库内现状，于是用户改完点预览
	// 看到的永远是旧规则集/旧哈希、`in_ruleset` 恒 false —— 那不是预览，是欺骗。
	// 请求体是可选的（空体 = 预览库里这一条），给了就按部分更新规则合并。
	p, ok := s.decodeOptionalPolicy(w, r, stored)
	if !ok {
		return
	}
	if status, code, iss := s.validatePolicyForSave(ctx, p); status != 0 {
		writeSaveIssues(w, status, code, iss)
		return
	}
	s.writePreviewWith(w, r, p, http.StatusOK)
}

// writePolicySaved 是"保存成功"的统一出口：策略正文 + 预览（plan_hash / pending）。
func (s *Server) writePolicySaved(w http.ResponseWriter, r *http.Request, p *policy.Policy, status int) {
	resp := policyView(p)
	resp["pending"] = true
	preview, err := s.d.Routing.Plan(r.Context(), nil)
	if err != nil {
		// 策略已经落库：如实回 201/200 + issues（"保存成功但算不出计划"），
		// 绝不把一次成功的写入报成失败 —— 那会让用户重复提交。
		resp["issues"] = redactIssues([]domain.Issue{planIssue(err)})
		WriteJSON(w, status, resp)
		return
	}
	resp["plan_hash"] = preview.PlanHash
	resp["summary"] = previewSummary(preview, p.ID)
	WriteJSON(w, status, resp)
}

// writePreviewWith 输出预览正文（含 nft 文本前 N 行与 ip ops）。
//
// p 通过 override 进入编译输入：**不落库**，但结果里必须能看到它
// （`in_ruleset:true` 与基于它算出的 plan_hash）。
func (s *Server) writePreviewWith(w http.ResponseWriter, r *http.Request, p *policy.Policy, status int) {
	preview, err := s.d.Routing.Plan(r.Context(), p)
	if err != nil {
		// 预览失败要能解释清楚：编译失败（策略/守卫）与站点冲突是两类，码不同。
		if errors.Is(err, routing.ErrSiteConflict) {
			peers, perr := s.allPeers(r.Context())
			if perr == nil {
				writeIssues(w, http.StatusUnprocessableEntity, routing.SiteConflictIssues(peers, s.guard(r.Context()).Local))
				return
			}
		}
		WriteErrDetail(w, http.StatusUnprocessableEntity, "PLAN_FAILED",
			"无法生成规则集计划", "见 detail；通常是某条策略命中了管理面或字段非法",
			safeErr(err))
		return
	}
	body := policyView(p)
	body["plan_hash"] = preview.PlanHash
	body["pending"] = true
	body["summary"] = previewSummary(preview, p.ID)
	body["nft"] = nftHead(preview.Nft)
	body["nft_bytes"] = len(preview.Nft)
	body["nft_total_lines"] = strings.Count(preview.Nft, "\n")
	body["ops"] = opTexts(preview.Ops)
	body["warnings"] = redactIssues(preview.Warnings)
	WriteJSON(w, status, body)
}

// previewSummary 是编译产物的摘要（T17 的"这次会动什么"）。
func previewSummary(pv routing.Preview, policyID string) map[string]any {
	tunnels := previewTunnels(pv.Ruleset)
	inRuleset := false
	comment := ""
	for _, r := range pv.Ruleset.MarkOut {
		if r.PolicyID == policyID {
			inRuleset = true
			comment = r.Comment
			break
		}
	}
	return map[string]any{
		// 规则条数分两条链报：out（本机进程）与 pre（转发）是两套判据，
		// 只报一个总数会让"按进程分流的策略不进 pre"看起来像丢了一条规则。
		"rules_out": len(pv.Ruleset.MarkOut), "rules_pre": len(pv.Ruleset.MarkPre),
		"rules": len(pv.Ruleset.MarkOut) + len(pv.Ruleset.MarkPre),
		"sets":  len(pv.Ruleset.Sets), "tunnels": tunnels,
		"policy_id": policyID, "in_ruleset": inRuleset, "rule_comment": comment,
		"mark_out": len(pv.Ruleset.MarkOut) - 1, // 减去守卫那一条（guard 永远在首位）
		"ip_ops":   len(pv.Ops),
	}
}

// previewTunnels 是编译产物里的隧道摘要（预览接口与全局预览共用一份）。
//
// 抽出来而不是各写一遍：两处字段名一旦漂移，UI 的隧道表就会在一处显示 masquerade、
// 另一处显示空白 —— 而 masquerade 正是站点到站点（no_masquerade）的判据。
func previewTunnels(rs policy.Ruleset) []map[string]any {
	out := make([]map[string]any, 0, len(rs.Tunnels))
	for _, t := range rs.Tunnels {
		out = append(out, map[string]any{
			"profile_id": t.ProfileID, "iface": t.Iface, "idx": t.Idx,
			"mark": fmt.Sprintf("0x%04x", t.Mark), "table": t.Table, "masquerade": t.Masquerade,
		})
	}
	return out
}

// nftHead 取 nft 文本的前 N 行（带"已截断"标记由调用方给的 nft_bytes/行数判断）。
func nftHead(text string) []string {
	lines := strings.Split(text, "\n")
	if len(lines) > maxPreviewNftLines {
		lines = lines[:maxPreviewNftLines]
	}
	return lines
}

// opTexts 把 ip 命令渲染成可读 argv 行（与 policy.RenderOpsText 同一口径）。
func opTexts(ops []policy.IPOp) []string {
	out := make([]string, 0, len(ops))
	for _, op := range ops {
		out = append(out, strings.Join(op.Argv, " "))
	}
	return out
}

// writeSaveIssues 是"保存被拒"的统一出口：issue 级问题 → 按 code 映射状态码。
func writeSaveIssues(w http.ResponseWriter, status int, code string, iss []domain.Issue) {
	// 422 走 {"issues":[…]}（字段级，UI 要逐项标红）；400 走错误信封（code 是契约）。
	if status == http.StatusUnprocessableEntity {
		writeIssues(w, status, iss)
		return
	}
	first := ""
	if len(iss) > 0 {
		first = iss[0].Message
	}
	WriteJSON(w, status, errBody{Error: errDetail{
		Code: code, Message: first, Hint: "见 detail 里的逐条问题",
		Detail: issueText(iss), TraceID: traceID(w),
	}})
}

// issueText 把 issue 列表压成一行（detail 用；不含任何密钥材料）。
func issueText(iss []domain.Issue) string {
	parts := make([]string, 0, len(iss))
	for _, i := range iss {
		if i.Field != "" {
			parts = append(parts, i.Field+": "+i.Message)
			continue
		}
		parts = append(parts, i.Message)
	}
	return strings.Join(parts, "；")
}

// writePolicyStoreErr 把 store 的策略写错误翻译成稳定码。
//
// store.PolicyError 的 Code 本身就是契约（POLICY_INVALID / HOPS_PRIORITY_CONFLICT /
// HOPS_PROFILE_MISSING），所以这里不能落进 writeMappedErr 的"DUPLICATE_NAME"分支 ——
// 那会把"优先级重复"说成"名称已存在"，用户会去改名字而真正的问题还在。
func (s *Server) writePolicyStoreErr(w http.ResponseWriter, err error) {
	var pe *store.PolicyError
	if errors.As(err, &pe) {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusUnprocessableEntity // 引用了不存在的实例
		}
		if len(pe.Issues) > 0 {
			writeIssues(w, status, pe.Issues)
			return
		}
		WriteErrDetail(w, status, pe.Code, pe.Msg, "见 hint", "")
		return
	}
	writeMappedErr(w, err, http.StatusInternalServerError, "STORE_ERROR", "保存策略失败")
}

// planIssue 把"算不出计划"包成一条 warning 级 issue（列表/保存后的响应里用它）。
func planIssue(err error) domain.Issue {
	return domain.Issue{Field: "routing", Code: "PLAN_FAILED", Severity: domain.SeverityWarning,
		Message: "暂时无法生成规则集计划", Hint: safeErr(err)}
}

// policyView 是策略对外的稳定形状（snake_case，字段名即契约）。
func policyView(p *policy.Policy) map[string]any {
	hops := make([]map[string]any, 0, len(p.Egress))
	for _, h := range p.HopsSorted() {
		hops = append(hops, map[string]any{"priority": h.Priority, "profile_id": h.ProfileID})
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "enabled": p.Enabled, "sort_order": p.SortOrder,
		"match": p.Match, "egress": hops, "health": p.Health.Normalize(),
		"switchback": string(p.Switchback), "on_all_down": p.DownMode(),
	}
}
