import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { applyBlockReason, verifyTone } from "../gate";
import { Action, Badge, ErrorBox, Notice } from "../ui";

// 路由自检页（T17）。
//
// 三块只读视图 + 两个动作：
//   ① 隧道表（iface/idx/mark/table/prio/health/active）
//   ② 规则与路由（现行 ip rule + 期望路由表）
//   ③ 自检（每条隧道 probe/mark → dev；observed=false 显示"未观测"，不符显示 502 的 detail）
// 再加上"每个实例的 route-verify"（ip route get 期望 vs 实际）。
//
// 观测纪律（硬约束 1）：`observed=true` 只表示"至少一项真采集"，所以逐项标记
// （rules/counters/main_routes/risks）都要渲染出来。未观测**不得**显示成通过或不存在。
// 私钥/PSK 与本页无关：这里只有 mark、表号、接口名与内核路由决策。

function healthOf(t: api.TunnelState): { text: string; tone: string } {
  const h = t.health ?? {};
  const state = String(h.State ?? "");
  switch (state) {
    case "up":
      return { text: "up", tone: "ok" };
    case "down":
      return { text: "down", tone: "fail" };
    case "degraded":
      return { text: "degraded", tone: "warn" };
    default:
      return { text: "unknown（未探测）", tone: "warn" };
  }
}

export function Routing() {
  const [st, setSt] = useState<api.RoutingState | null>(null);
  const [profiles, setProfiles] = useState<api.Profile[]>([]);
  const [verifies, setVerifies] = useState<Record<string, api.RouteVerify | api.ApiError>>({});
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [verifyErr, setVerifyErr] = useState<api.ApiError | null>(null);
  const [notice, setNotice] = useState("");
  // 全局预览：只读地问"现在点应用会装载哪一份规则集"。状态不可信时也能用 ——
  // 它走的是同一个 Plan（不落盘、不装载），正好用来核对"我看到的哈希"与"库里的策略"是否一致。
  const [preview, setPreview] = useState<api.RoutingPreview | null>(null);
  const [busy, setBusy] = useState(false);

  const nameOf = (id: string) => profiles.find((p) => p.id === id)?.name ?? id;

  async function refresh() {
    setBusy(true);
    try {
      const [s, pf] = await Promise.all([api.routingState(), api.listProfiles()]);
      setSt(s);
      setProfiles(pf);
      setErr(null);
    } catch (e) {
      setErr(api.toApiError(e));
      setSt(null);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // runVerifies 逐个实例跑 route-verify。
  // 每个实例单独 settle：一个 502 不该让其它实例的自检结果消失（那正是排障时最需要的部分）。
  async function runVerifies() {
    setBusy(true);
    setVerifyErr(null);
    const out: Record<string, api.RouteVerify | api.ApiError> = {};
    for (const p of profiles) {
      try {
        out[p.id] = await api.routeVerify(p.id);
      } catch (e) {
        out[p.id] = api.toApiError(e);
      }
    }
    setVerifies(out);
    // 只要有一条"真的不符/跑不起来"，就在页面顶部给一个页面级提示（逐条明细仍在下面）。
    // 注意：200+observed=false（没测成）**不**算页面级错误 —— 它既不是通过也不是失败。
    for (const v of Object.values(out)) {
      if (v instanceof api.ApiError && (v.code === "ROUTE_VERIFY_FAILED" || v.code === "ROUTE_VERIFY_UNAVAILABLE")) {
        setVerifyErr(v);
        break;
      }
    }
    setBusy(false);
  }

  async function doPreview() {
    setBusy(true);
    setErr(null);
    try {
      setPreview(await api.previewRouting());
    } catch (e) {
      setErr(api.toApiError(e));
      setPreview(null);
    } finally {
      setBusy(false);
    }
  }

  async function rollback() {
    if (!confirm("回滚规则集到上一代？\n\n会同时把库里的生效出口写回那一代；只能回退一代。")) return;
    setBusy(true);
    setNotice("");
    setErr(null);
    try {
      const res = await api.rollbackRouting();
      setNotice(`已回滚到第 ${res.generation} 代规则集（hash ${res.plan_hash.slice(0, 12)}…，${res.ops} 条 ip 变更）。`);
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  const blocked = applyBlockReason(st);

  return (
    <div class="stack">
      <div class="card">
        <div class="card-head">
          <h2>路由自检</h2>
          {st && <Badge status={st.observed ? "ok" : "warn"}>{st.observed ? "已观测" : "未观测"}</Badge>}
          {st && <span class="badge">第 {st.generation} 代</span>}
          {st && <span class="mono muted small">hash={(st.last_hash || "—").slice(0, 12)}</span>}
          <button type="button" class="btn ghost" onClick={() => refresh()} disabled={busy}>
            重新自检
          </button>
          <button
            type="button"
            class="btn"
            disabled={busy}
            title="只读地算出「现在应用会装载哪一份规则集」（不落盘、不装载）"
            onClick={doPreview}
          >
            预览规则集
          </button>
          <Action onClick={rollback} busy={busy} danger title="回到上一代规则集（同时回写库里的生效出口）">
            回滚规则集
          </Action>
        </div>
        <ErrorBox err={err} />
        <Notice text={notice} tone="ok" />
        {st && (
          <p class="mono muted small">
            最近装载：{st.last_loaded_at ? new Date(st.last_loaded_at).toLocaleString() : "从未装载"} · 装载次数 {st.reloads} ·
            mark 基值 0x{st.mark.toString(16)} · 管理端口 {st.guard.port}
          </p>
        )}
        {blocked && (
          <div class="notice fail">
            <strong>「应用」已被禁用</strong>：{blocked}
          </div>
        )}
        {preview && (
          <p class="mono small">
            全局预览：hash={preview.hash.slice(0, 16)}… · {preview.rule_count} 条规则 · {preview.tunnels.length} 条隧道 ·{" "}
            {preview.ops.length} 条 ip 变更
            {preview.warnings.length > 0 && <span class="warn-line"> （{preview.warnings.length} 条警告，见分流策略页）</span>}
          </p>
        )}
        {st && (
          <div class="chips">
            <Badge status={st.rules_observed ? "ok" : "warn"}>ip rule {st.rules_observed ? "已观测" : "未观测"}</Badge>
            <Badge status={st.main_routes_observed ? "ok" : "warn"}>主表路由 {st.main_routes_observed ? "已观测" : "未观测"}</Badge>
            <Badge status={st.counters_observed ? "ok" : "warn"}>计数器 {st.counters_observed ? "已观测" : "未观测"}</Badge>
            <Badge status={st.risks_observed ? "ok" : "warn"}>风险判定 {st.risks_observed ? "已完成" : "未完成（未装载 ≠ 没有风险）"}</Badge>
          </div>
        )}
        {st && st.risks.length > 0 && (
          <div class="errorbox">
            <div class="err-code mono">risks（{st.risks.length}）</div>
            <div class="err-msg">现状快照有已知缺口，应用会被拒绝（fail-closed）。</div>
            <ul class="issue-list">
              {st.risks.map((r, n) => (
                <li key={n} class="issue error">
                  <span class="issue-sev error">风险</span>
                  <span class="issue-msg">{r}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {st && st.problems.length > 0 && (
          <ul class="issue-list">
            {st.problems.map((p, n) => (
              <li key={n} class="issue warning">
                <span class="issue-sev warning">未观测</span>
                <span class="issue-msg">{p}</span>
              </li>
            ))}
          </ul>
        )}
        {!st && !err && <p class="muted">读取中…</p>}
      </div>

      {st && (
        <div class="card">
          <div class="card-head">
            <h2>隧道</h2>
            <span class="badge">{st.tunnels.length}</span>
          </div>
          {st.tunnels.length === 0 ? (
            <p class="muted">当前没有可用隧道（没有实例，或实例都没有分配编号）。</p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>实例</th>
                  <th>接口</th>
                  <th>idx</th>
                  <th>mark</th>
                  <th>表</th>
                  <th>rule prio</th>
                  <th>健康</th>
                  <th>出口</th>
                  <th>计数（rx/tx）</th>
                </tr>
              </thead>
              <tbody>
                {st.tunnels.map((t) => {
                  const h = healthOf(t);
                  const c = st.iface?.[t.iface];
                  return (
                    <tr key={t.profile_id}>
                      <td>
                        <a href={`#/profiles/${t.profile_id}`}>{nameOf(t.profile_id)}</a>
                      </td>
                      <td class="mono">{t.iface}</td>
                      <td class="mono">{t.idx}</td>
                      <td class="mono">{t.mark}</td>
                      <td class="mono">{t.table}</td>
                      <td class="mono">{t.prio}</td>
                      <td>
                        <Badge status={h.tone}>{h.text}</Badge>
                      </td>
                      <td>{t.active ? <Badge status="ok">当前活动</Badge> : <span class="muted">备用</span>}</td>
                      <td class="mono small">
                        {c && c.observed ? `${c.rx_bytes} / ${c.tx_bytes}` : <span class="muted">未观测</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {st && (
        <div class="card">
          <div class="card-head">
            <h2>规则与路由</h2>
            <span class="badge">ip rule {st.rules.length}</span>
            <span class="badge">路由 {st.routes.length}</span>
          </div>
          {!st.rules_observed ? (
            <p class="muted">ip rule 未观测：这里不显示任何条目 —— 未观测不等于"没有规则"。</p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>prio</th>
                  <th>from</th>
                  <th>mark</th>
                  <th>to</th>
                  <th>table</th>
                </tr>
              </thead>
              <tbody>
                {st.rules.map((r, n) => (
                  <tr key={n}>
                    <td class="mono">{r.prio}</td>
                    <td class="mono">{r.from_all ? "all" : "—"}</td>
                    <td class="mono">{r.has_mark ? r.mark : <span class="muted">无</span>}</td>
                    <td class="mono">{r.has_to ? r.to : "—"}</td>
                    <td class="mono">{r.table}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {st.routes.length > 0 && (
            <table class="table">
              <thead>
                <tr>
                  <th>表</th>
                  <th>目标</th>
                  <th>dev</th>
                </tr>
              </thead>
              <tbody>
                {st.routes.map((r, n) => (
                  <tr key={n}>
                    <td class="mono">{r.table}</td>
                    <td class="mono">{r.dst}</td>
                    <td class="mono">{r.dev}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {st.counters.length > 0 && (
            <>
              <h3>规则计数器（随流量增长说明规则真的命中）</h3>
              <table class="table">
                <thead>
                  <tr>
                    <th>链</th>
                    <th>注释</th>
                    <th>包</th>
                    <th>字节</th>
                    <th>存在</th>
                  </tr>
                </thead>
                <tbody>
                  {st.counters.map((c, n) => (
                    <tr key={n}>
                      <td class="mono">{c.chain}</td>
                      <td class="mono small">{c.comment}</td>
                      <td class="mono">{c.packets}</td>
                      <td class="mono">{c.bytes}</td>
                      <td>{c.present ? <Badge status="ok">在</Badge> : <Badge status="warn">不在</Badge>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      )}

      {st && (
        <div class="card">
          <div class="card-head">
            <h2>装载自检（每隧道 probe/mark → dev）</h2>
            <span class="badge">{st.checks.length} 项</span>
          </div>
          {st.checks.length === 0 ? (
            <p class="muted">还没有自检结果：自检只在**成功装载**之后产生，所以"没有条目"不等于"通过"。</p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>探测</th>
                  <th>mark</th>
                  <th>期望 dev</th>
                  <th>表</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                {st.checks.map((c, n) => (
                  <tr key={n}>
                    <td class="mono">{c.probe}</td>
                    <td class="mono">{c.mark}</td>
                    <td class="mono">{c.iface}</td>
                    <td class="mono">{c.table}</td>
                    <td title={c.raw}>
                      {!c.observed ? (
                        <Badge status="warn">未观测</Badge>
                      ) : c.ok ? (
                        <Badge status="ok">通过{vacuousNote(c)}</Badge>
                      ) : (
                        <Badge status="fail">不符</Badge>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <div class="card">
        <div class="card-head">
          <h2>实例路由自检（ip route get）</h2>
          <Action onClick={runVerifies} busy={busy} title="对每个实例断言：带该标记的流量真的走了自己的隧道">
            逐个自检
          </Action>
        </div>
        <ErrorBox err={verifyErr} />
        <p class="muted small">
          判据来自内核本身（<code class="mono">ip -4 route get &lt;probe&gt; mark &lt;mark&gt;</code>），不是"规则集里写没写"：
          规则集写对了但没生效只有内核能回答。
        </p>
        {profiles.length === 0 && <p class="muted">还没有实例。</p>}
        {profiles.length > 0 && Object.keys(verifies).length === 0 && <p class="muted">尚未自检。</p>}
        {profiles.map((p) => {
          const v = verifies[p.id];
          if (!v) return null;
          if (v instanceof api.ApiError) {
            // 502 ROUTE_VERIFY_FAILED / ROUTE_VERIFY_UNAVAILABLE 都走这里：失败要醒目。
            return (
              <div key={p.id} class="errorbox">
                <div class="err-code mono">
                  {p.name} · {v.status} · {v.code}
                </div>
                <div class="err-msg">{v.message}</div>
                {v.hint && <div class="err-hint muted">{v.hint}</div>}
              </div>
            );
          }
          const tone = verifyTone(v);
          return (
            <div key={p.id} class={tone.tone === "fail" ? "errorbox" : "notice"}>
              <div class="err-code mono">
                {p.name} · {v.iface} · mark {v.mark}
              </div>
              <div class={tone.tone === "fail" ? "err-msg" : ""}>{tone.text}</div>
              <div class="mono muted small">{v.argv}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// vacuousNote 说明"自检通过但没有真正检查任何点"（vacuous）：那不是通过，是没测。
function vacuousNote(c: api.RouteCheck): string {
  if (c.vacuous) return "（空检查：没有可检查的探针）";
  if (c.total > 0 && c.checked < c.total) return `（已检查 ${c.checked}/${c.total}）`;
  return "";
}
