import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { applyBlockReason, applyReady, previewedHashAfterPreview, refreshPlanAfterStale, useRoutingGate } from "../gate";
import { Action, Badge, ErrorBox, Notice, ReadOnlyHint } from "../ui";
import { useSession } from "../session";
import {
  ON_ALL_DOWN_OPTIONS,
  SWITCHBACK_OPTIONS,
  describeHops,
  describeMatch,
  emptyForm,
  formFromPolicy,
  hopLabel,
  moveHop,
  renumber,
  splitList,
  toReq,
  validateLocally,
  type PolicyForm,
} from "./policies.logic";

// 分流策略页（T17）。
//
// 三步语义（与后端 R3 一致，界面必须让人看得见）：
//   ① 保存  = 只改库，返回 plan_hash（pending:true）——**内核没动**；
//   ② 预览  = 只算不写，给出这份策略在规则集里的落点（nft 前 20 行 + ip ops）；
//   ③ 应用  = POST /routing/apply {plan_hash}，一次装载全量规则集。
//
// 三条硬约束落在本文件里：
//   - 私钥/PSK 不出现在任何字段里（策略只描述"哪些流量走哪个出口"）；
//   - 409 PLAN_STALE → 自动重新预览并提示，**不**偷偷用新哈希重试；
//     409 ROUTING_BUSY → 明说"稍后重试、本次未执行"，绝不显示成成功；
//   - state.observed=false 或 risks 非空 → "应用"按钮禁用并给出原因（gate.ts）。

function fmtTime(s?: string): string {
  if (!s) return "—";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return s;
  return d.toLocaleString();
}

// activeHopText 把"当前生效出口"翻成人话。
//
// hop_kinds 是必需的：阻断（on_all_down=block）与直连的 active_hop 都是 ""，
// 只看 active_hop 会把"流量被丢弃"显示成"走直连"——那是两种完全不同的后果。
function activeHopText(id: string, st: api.RoutingState | null, nameOf: (x: string) => string): { text: string; tone: string } {
  if (!st) return { text: "未观测", tone: "warn" };
  const kind = st.hop_kinds?.[id] ?? "unknown";
  const ps = st.policies?.find((p) => p.id === id);
  switch (kind) {
    case "tunnel":
      return { text: ps?.active_hop ? nameOf(ps.active_hop) : "（未记录）", tone: "ok" };
    case "direct":
      return { text: "直连（明文出口）", tone: "warn" };
    case "blocked":
      return { text: "阻断（全候选不可用，按 on_all_down 丢弃）", tone: "fail" };
    default:
      return { text: ps ? "尚未切换（无活动出口记录）" : "不在规则集内", tone: "warn" };
  }
}

// lastSwitch 取最近一条切换类事件（policy.switched / switch_slow / switch_stale）。
// 事件表按 id 降序返回，所以第一条命中的就是最近一次。
function lastSwitch(id: string, events: api.EventView[]): api.EventView | null {
  for (const e of events) {
    if (e.policy_id === id && e.kind.startsWith("policy.swit")) return e;
  }
  return null;
}

export function Policies() {
  const { readonly } = useSession();
  const gate = useRoutingGate();
  const [list, setList] = useState<api.PolicyList | null>(null);
  const [profiles, setProfiles] = useState<api.Profile[]>([]);
  const [events, setEvents] = useState<api.EventView[]>([]);
  const [form, setForm] = useState<PolicyForm | null>(null);
  const [preview, setPreview] = useState<api.PolicyPreview | null>(null);
  // globalPreview 是"没有打开编辑器时"的预览结果（POST /routing/preview）。
  // 它与 form 预览是同一个 Plan 实现，只是不带未保存的 override。
  const [globalPreview, setGlobalPreview] = useState<api.RoutingPreview | null>(null);
  const [hash, setHash] = useState("");
  // previewedHash 记录"最近一次**成功预览**的哈希"（审查 F2）：
  // 应用的前置条件是它 === hash。列表顶层的 plan_hash 不算 —— 用户没看过那份规则集。
  const [previewedHash, setPreviewedHash] = useState("");
  // dirty = 编辑器里有**未保存**的改动（F4）。它参与 applyReady 的判定：
  // 带未保存 override 的预览 hash 与库里的规则集不是同一份，用它 apply 必然 409。
  const [dirty, setDirty] = useState(false);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [dragFrom, setDragFrom] = useState<number | null>(null);

  const nameOf = (id: string) => profiles.find((p) => p.id === id)?.name ?? id;

  async function refresh() {
    try {
      const [pl, pf, ev] = await Promise.all([api.listPolicies(), api.listProfiles(), api.listEvents(100).catch(() => [])]);
      setList(pl);
      setProfiles(pf);
      setEvents(ev);
      setHash(pl.plan_hash ?? "");
    } catch (e) {
      setErr(api.toApiError(e));
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function openNew() {
    setForm(emptyForm());
    setPreview(null);
    setGlobalPreview(null);
    setPreviewedHash("");
    setDirty(false);
    setNotice("");
    setErr(null);
  }

  function openEdit(p: api.Policy) {
    setForm(formFromPolicy(p));
    setPreview(null);
    setGlobalPreview(null);
    setPreviewedHash("");
    setDirty(false);
    setNotice("");
    setErr(null);
  }

  function patch(fn: (f: PolicyForm) => PolicyForm) {
    setForm((cur) => (cur ? fn(cur) : cur));
    setDirty(true);
  }

  // doPreview 预览"表单里这份（未必保存过的）配置"。
  //
  // 必须带上未保存的改动：只看库内现状的预览，会让用户改完之后看到的永远是旧规则集
  // 与旧哈希（in_ruleset 恒 false）——那不是预览。
  // previewNow 是"取一份预览"的**唯一**实现，由 `doPreview` 与 PLAN_STALE 的自动刷新共用。
  //
  // 有编辑器时带表单（含未保存改动）；没有编辑器时走**全局预览**（F1）——
  // 这正是此前缺失的那条路：没有 form 也要能拿到（刷新）可应用的 hash，
  // 否则 `409 PLAN_STALE` 之后页面无路可走（提示"手动点预览"而预览按钮是灰的）。
  async function previewNow(): Promise<{ hash: string }> {
    if (form) {
      const body = toReq(form);
      const pv = form.id ? await api.previewPolicy(form.id, body) : await api.previewNewPolicy(body);
      setPreview(pv);
      setGlobalPreview(null);
      return { hash: pv.plan_hash ?? "" };
    }
    const pv = await api.previewRouting();
    setGlobalPreview(pv);
    setPreview(null);
    return { hash: pv.hash };
  }

  async function doPreview(): Promise<string | null> {
    setErr(null);
    try {
      const { hash: fresh } = await previewNow();
      if (!fresh) {
        // 算不出计划时后端会给 422；走到这里说明响应缺哈希（契约问题），别假装成功。
        setNotice("预览没有返回可用的 plan_hash：请检查服务端日志后再试。");
        return null;
      }
      setHash(fresh);
      // F4：预览照常可用（用户要看到改完的效果），但**有未保存编辑时不得**把它
      // 当成应用凭据 —— 那份 hash 对应的是 override，不是库里的规则集。
      setPreviewedHash(previewedHashAfterPreview({ dirty, hash: fresh }));
      setNotice(
        dirty
          ? "预览包含未保存改动，应用前请先保存：保存后需要重新预览一次。"
          : `已生成预览（哈希 ${fresh.slice(0, 12)}…）：确认规则集后再点应用。`,
      );
      return fresh;
    } catch (e) {
      setErr(api.toApiError(e));
      return null;
    }
  }

  async function save() {
    if (!form) return;
    setBusy(true);
    setErr(null);
    setNotice("");
    try {
      const body = toReq(form);
      const saved = form.id ? await api.updatePolicy(form.id, body) : await api.createPolicy(body);
      // 保存后后端已经把新哈希给我们了（省一次往返 = 少一个 TOCTOU 窗口）。
      if (saved.plan_hash) setHash(saved.plan_hash);
      setPreview(saved);
      setGlobalPreview(null);
      // 保存**不算**预览（F2）：用户还没看过这份规则集，必须显式点一次预览才能应用。
      // 同时清掉"未保存"标记（F4）：库与表单已经一致，下一次预览的 hash 才是可应用的。
      setPreviewedHash("");
      setDirty(false);
      setForm({ ...form, id: saved.id });
      setNotice(
        `已保存到库（仍未生效）。下一步请点「预览」看一眼规则集（哈希 ${(saved.plan_hash ?? "").slice(0, 12)}…），确认后再应用。`,
      );
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function apply() {
    setBusy(true);
    setErr(null);
    setNotice("");
    try {
      // F2：前置条件是"当前 hash 来自一次成功的预览"，不是"hash 非空"。
      const ready = applyReady({ previewedHash, currentHash: hash, dirty });
      if (!ready.ok) {
        setNotice(ready.reason);
        return;
      }
      try {
        const res = await api.applyRouting(hash);
        setNotice(
          res.skipped
            ? `内容未变，已跳过装载（内核零改动，第 ${res.generation} 代）。`
            : `已装载第 ${res.generation} 代规则集（${res.ops} 条 ip 变更）。`,
        );
        setPreview(null);
        setGlobalPreview(null);
      } catch (e) {
        const ae = api.toApiError(e);
        if (ae.code === "PLAN_STALE") {
          // 计划过期：走**唯一**的刷新路径（F1）—— 重新预览，把新哈希摆出来让用户确认。
          // 这里**不需要**页面上有编辑器：没 form 时自动改用全局预览，
          // 因此"列表入口 + 过期"不再是死路。
          try {
            const fresh = await refreshPlanAfterStale(previewNow);
            setHash(fresh.hash);
            // 有未保存编辑时刷新出来的仍是 override 预览，不能当应用凭据（F4）。
            setPreviewedHash(previewedHashAfterPreview({ dirty, hash: fresh.hash }));
            setNotice(fresh.notice);
          } catch (e2) {
            setPreviewedHash("");
            setErr(api.toApiError(e2));
          }
          return;
        }
        if (ae.code === "ROUTING_BUSY") {
          // 单飞：本次根本没执行。绝不能说"已应用"。
          setNotice("另一个规则集变更正在进行，本次未执行 —— 请稍后重试（不要当成已生效）。");
          return;
        }
        if (ae.code === "RULE_RISKS_PRESENT" || ae.code === "STATE_UNOBSERVED") {
          await gate.refresh();
          throw e;
        }
        throw e;
      }
      await Promise.all([refresh(), gate.refresh()]);
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(p: api.Policy) {
    if (!confirm(`删除策略「${p.name}」？\n\n只删库：内核里的规则会保留到下一次「应用」。`)) return;
    setBusy(true);
    setErr(null);
    setNotice("");
    try {
      await api.deletePolicy(p.id);
      setNotice(`已删除「${p.name}」。规则集要等「应用」才会更新。`);
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  const blocked = applyBlockReason(gate.state);
  const ready = applyReady({ previewedHash, currentHash: hash, dirty });
  // 本地预检：兜底策略忽略条件，所以兜底时不校验网段（否则会报一堆"反正不会用"的错误）。
  const localErrs = form
    ? validateLocally(
        {
          ports: form.ports,
          fallback: form.fallback,
          dst: form.fallback ? [] : splitList(form.dstText),
          src: form.fallback ? [] : splitList(form.srcText),
        },
        gate.state?.guard?.port || undefined,
      )
    : [];

  return (
    <div class="stack">
      <ReadOnlyHint />

      {/* 安全门禁：不可应用时把原因直接写在页面上（而不是只在按钮 tooltip 里）。 */}
      {blocked && (
        <div class="notice fail">
          <strong>已禁用「应用」</strong>：{blocked}
          {" "}
          <a href="#/routing">去路由自检页看现状</a>
        </div>
      )}
      {gate.err && <ErrorBox err={gate.err} />}

      <div class="card">
        <div class="card-head">
          <h2>分流策略</h2>
          <span class="badge">{list?.policies.length ?? 0} 条</span>
          {gate.state && <span class="badge">{gate.state.observed ? `第 ${gate.state.generation} 代` : "状态未观测"}</span>}
          <button type="button" class="btn ghost" onClick={() => refresh()} disabled={busy}>
            刷新
          </button>
          <Action onClick={openNew} busy={busy} primary>
            新建策略
          </Action>
        </div>

        <ErrorBox err={err} />
        <Notice text={notice} tone={notice.includes("过期") || notice.includes("未执行") || notice.includes("失败") ? "warn" : "ok"} />
        {list?.issues && list.issues.length > 0 && <ErrorBox issues={list.issues} />}

        {!list && <p class="muted">读取中…</p>}
        {list && list.policies.length === 0 && (
          <p class="muted">
            还没有策略。先 <a href="#/profiles">建一个实例</a>，再回来加一条「分流策略」——没有策略时规则集只有守卫规则。
          </p>
        )}

        {list && list.policies.length > 0 && (
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>启用</th>
                <th>归类条件</th>
                <th>候选出口顺序</th>
                <th>当前生效</th>
                <th>最近切换</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.policies.map((p) => {
                const act = activeHopText(p.id, gate.state, nameOf);
                const sw = lastSwitch(p.id, events);
                return (
                  <tr key={p.id}>
                    <td>
                      <a href={`#/policies`} onClick={() => openEdit(p)}>
                        {p.name}
                      </a>
                      <div class="mono muted small">{p.id}</div>
                    </td>
                    <td>
                      <Badge status={p.enabled ? "ok" : "warn"}>{p.enabled ? "启用" : "停用"}</Badge>
                      <div class="muted small">{p.switchback === "auto" ? "自动回切" : p.switchback === "never" ? "从不回切" : "手动回切"}</div>
                    </td>
                    <td class="small">{describeMatch(p.match)}</td>
                    <td class="small">{describeHops(p.egress, nameOf)}</td>
                    <td>
                      <Badge status={act.tone} title={gate.state?.hop_kinds?.[p.id] ?? ""}>
                        {act.text}
                      </Badge>
                    </td>
                    <td class="small">
                      {sw ? (
                        <span title={sw.detail || ""}>
                          {fmtTime(sw.at)}
                          <div class="muted">{sw.kind === "policy.switch_slow" ? "切换超预算" : sw.message}</div>
                        </span>
                      ) : (
                        <span class="muted">尚无切换记录</span>
                      )}
                    </td>
                    <td>
                      <div class="row">
                        <button type="button" class="btn" onClick={() => openEdit(p)} disabled={busy}>
                          编辑
                        </button>
                        <Action onClick={() => remove(p)} busy={busy} danger>
                          删除
                        </Action>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}

        <div class="row" style={{ marginTop: 12 }}>
          {/* 预览在**没有编辑器时也必须是可点的**（F1）：它是 PLAN_STALE 之后唯一的刷新入口。
              刻意用普通按钮而不是 Action：预览不写任何东西（不需要 CSRF），
              只读会话同样应该能看规则集会变成什么样 —— Action 会把写权限的禁用规则套在它身上。 */}
          <button
            type="button"
            class="btn"
            disabled={busy}
            title="算出当前（或编辑器里未保存的）配置会变成什么：不落盘、不跑命令"
            onClick={doPreview}
          >
            预览
          </button>
          <Action
            onClick={apply}
            busy={busy}
            primary
            disabled={!!blocked || !ready.ok}
            title={blocked || ready.reason || "按 plan_hash 一次性装载全量规则集"}
          >
            应用规则集
          </Action>
          <span class="mono muted small">
            待应用哈希：{hash ? `${hash.slice(0, 16)}…` : "（无）"} · 已预览：{previewedHash ? `${previewedHash.slice(0, 16)}…` : "尚未"}
            {dirty ? " · 有未保存编辑（保存后才能应用）" : ""}
          </span>
        </div>
        {!blocked && !ready.ok && <div class="notice warn">{ready.reason}</div>}
        <p class="muted small" style={{ marginBottom: 0 }}>
          「保存」只改库（pending），「应用」才装载内核 —— 规则集是全局单一产物，逐策略生效会制造不一致的中间态。
        </p>
      </div>

      {form && (
        <PolicyEditor
          form={form}
          profiles={profiles}
          busy={busy}
          readonly={readonly}
          localErrs={localErrs}
          dragFrom={dragFrom}
          setDragFrom={setDragFrom}
          patch={patch}
          onCancel={() => {
            // 关掉编辑器 = 放弃未保存改动：dirty 必须跟着清，否则「应用」会一直
            // 被"有未保存编辑"拦住（而此时已经没有编辑器可以保存了）。
            setForm(null);
            setPreview(null);
            setDirty(false);
          }}
          onSave={save}
          onPreview={doPreview}
          canApply={!blocked && ready.ok}
          applyReason={blocked || ready.reason}
          hash={hash}
          onApply={apply}
        />
      )}

      {preview && <PreviewCard pv={preview} nameOf={nameOf} />}
      {globalPreview && <GlobalPreviewCard pv={globalPreview} nameOf={nameOf} />}
    </div>
  );
}

// PolicyEditor 是策略编辑器。刻意把"条件/候选/探测/回切/全断"分成独立小节：
// 每一节都对应后端的一段校验（字段级 issue 会按 field 前缀落回对应小节）。
function PolicyEditor(props: {
  form: PolicyForm;
  profiles: api.Profile[];
  busy: boolean;
  readonly: boolean;
  localErrs: string[];
  dragFrom: number | null;
  setDragFrom: (n: number | null) => void;
  patch: (fn: (f: PolicyForm) => PolicyForm) => void;
  onCancel: () => void;
  onSave: () => void;
  onPreview: () => void;
  canApply: boolean;
  applyReason: string;
  hash: string;
  onApply: () => void;
}) {
  const { form: f, profiles, busy, patch } = props;
  const set = <K extends keyof PolicyForm>(k: K, v: PolicyForm[K]) => patch((cur) => ({ ...cur, [k]: v }));

  function setHop(i: number, profileID: string) {
    patch((cur) => ({ ...cur, hops: cur.hops.map((h, n) => (n === i ? { ...h, profile_id: profileID } : h)) }));
  }
  function moveHopTo(from: number, to: number) {
    patch((cur) => ({ ...cur, hops: moveHop(cur.hops, from, to) }));
  }
  function removeHop(i: number) {
    patch((cur) => ({ ...cur, hops: renumber(cur.hops.filter((_, n) => n !== i)) }));
  }
  function addHop() {
    patch((cur) => ({ ...cur, hops: renumber([...cur.hops, { priority: cur.hops.length + 1 }]) }));
  }
  function setPort(i: number, key: "proto" | "from" | "to", v: string) {
    patch((cur) => ({
      ...cur,
      ports: cur.ports.map((p, n) =>
        n === i ? { ...p, [key]: key === "proto" ? v : Number(v) } : p,
      ),
    }));
  }

  return (
    <div class="card">
      <div class="card-head">
        <h2>{f.id ? `编辑策略 ${f.name || f.id}` : "新建策略"}</h2>
        <Badge status={f.enabled ? "ok" : "warn"}>{f.enabled ? "启用" : "停用"}</Badge>
      </div>

      <div class="form-grid">
        <label class="field">
          <span>名称</span>
          <input value={f.name} placeholder="如：BT 走备用出口" onInput={(e) => set("name", (e.target as HTMLInputElement).value)} />
        </label>
        <label class="field">
          <span>启用</span>
          <select value={f.enabled ? "1" : "0"} onChange={(e) => set("enabled", (e.target as HTMLSelectElement).value === "1")}>
            <option value="1">启用</option>
            <option value="0">停用（不进规则集）</option>
          </select>
        </label>
      </div>

      <h3>归类条件</h3>
      <p class="muted small">各维度之间是「且」。兜底策略忽略其它条件（后端会给出警告）。</p>
      <label class="field">
        <span>兜底（未命中任何其它策略的流量）</span>
        <select value={f.fallback ? "1" : "0"} onChange={(e) => set("fallback", (e.target as HTMLSelectElement).value === "1")}>
          <option value="0">否（按下面的条件匹配）</option>
          <option value="1">是（catch-all，排在其它策略之后）</option>
        </select>
      </label>
      <div class="row">
        <label class="field grow">
          <span>源网段（每行一个 CIDR，留空 = 不限）</span>
          <textarea
            rows={3}
            disabled={f.fallback}
            value={f.srcText}
            placeholder={"192.168.1.0/24\n10.0.0.8/32"}
            onInput={(e) => set("srcText", (e.target as HTMLTextAreaElement).value)}
          />
        </label>
        <label class="field grow">
          <span>目标网段（每行一个 CIDR，留空 = 不限）</span>
          <textarea
            rows={3}
            disabled={f.fallback}
            value={f.dstText}
            placeholder={"0.0.0.0/0\n8.8.8.8/32"}
            onInput={(e) => set("dstText", (e.target as HTMLTextAreaElement).value)}
          />
        </label>
      </div>
      <label class="field">
        <span>cgroup v2 路径（每行一个，仅本机进程生效；转发流量无法按进程匹配）</span>
        <textarea
          rows={2}
          disabled={f.fallback}
          value={f.cgroupText}
          placeholder="system.slice/qbittorrent.service"
          onInput={(e) => set("cgroupText", (e.target as HTMLTextAreaElement).value)}
        />
      </label>

      <h3>端口段</h3>
      {f.ports.length === 0 && <p class="muted small">不限端口。</p>}
      {f.ports.length > 0 && (
        <table class="table">
          <thead>
            <tr>
              <th>协议</th>
              <th>起始</th>
              <th>结束</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {f.ports.map((p, i) => (
              <tr key={`${p.proto}-${i}`}>
                <td>
                  <select value={p.proto} disabled={f.fallback} onChange={(e) => setPort(i, "proto", (e.target as HTMLSelectElement).value)}>
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                  </select>
                </td>
                <td>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    disabled={f.fallback}
                    value={p.from}
                    onInput={(e) => setPort(i, "from", (e.target as HTMLInputElement).value)}
                  />
                </td>
                <td>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    disabled={f.fallback}
                    value={p.to}
                    onInput={(e) => setPort(i, "to", (e.target as HTMLInputElement).value)}
                  />
                </td>
                <td>
                  <button
                    type="button"
                    class="btn danger"
                    disabled={busy}
                    onClick={() => patch((cur) => ({ ...cur, ports: cur.ports.filter((_, n) => n !== i) }))}
                  >
                    删除
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div class="row">
        <button
          type="button"
          class="btn"
          disabled={busy || f.fallback}
          onClick={() => patch((cur) => ({ ...cur, ports: [...cur.ports, { proto: "tcp", from: 51413, to: 51413 }] }))}
        >
          添加端口段
        </button>
      </div>

      {props.localErrs.length > 0 && (
        <div class="errorbox">
          <div class="err-code mono">本地预检</div>
          <ul class="issue-list">
            {props.localErrs.map((m, n) => (
              <li key={n} class="issue error">
                <span class="issue-sev error">错误</span>
                <span class="issue-msg">{m}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <h3>候选出口（按顺序尝试，priority 自动连续）</h3>
      <p class="muted small">拖动或用 ↑ ↓ 调整顺序；「直连」= 不打标、走系统默认路由（明文出口）。</p>
      <table class="table">
        <thead>
          <tr>
            <th style={{ width: 40 }}>#</th>
            <th>出口</th>
            <th style={{ width: 200 }}>调整</th>
          </tr>
        </thead>
        <tbody>
          {f.hops.map((h, i) => (
            <tr
              key={i}
              draggable={!busy && !props.readonly}
              onDragStart={() => props.setDragFrom(i)}
              onDragOver={(e) => e.preventDefault()}
              onDrop={() => {
                if (props.dragFrom !== null) moveHopTo(props.dragFrom, i);
                props.setDragFrom(null);
              }}
              onDragEnd={() => props.setDragFrom(null)}
              class={props.dragFrom === i ? "dragging" : ""}
            >
              <td class="mono">{i + 1}</td>
              <td>
                <select value={h.profile_id ?? ""} disabled={busy} onChange={(e) => setHop(i, (e.target as HTMLSelectElement).value)}>
                  <option value="">直连（明文出口）</option>
                  {profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}（{p.iface || `fnv-wg${p.table_id}`}）
                    </option>
                  ))}
                </select>
                <div class="muted small">{hopLabel(h, (id) => profiles.find((p) => p.id === id)?.name ?? id)}</div>
              </td>
              <td>
                <div class="row">
                  <button type="button" class="btn" disabled={busy || i === 0} onClick={() => moveHopTo(i, i - 1)} title="上移">
                    ↑
                  </button>
                  <button type="button" class="btn" disabled={busy || i === f.hops.length - 1} onClick={() => moveHopTo(i, i + 1)} title="下移">
                    ↓
                  </button>
                  <button type="button" class="btn danger" disabled={busy || f.hops.length <= 1} onClick={() => removeHop(i)}>
                    删除
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div class="row">
        <button type="button" class="btn" disabled={busy} onClick={addHop}>
          添加候选
        </button>
      </div>

      <h3>探测与切换</h3>
      <div class="form-grid">
        <label class="field">
          <span>探测方式</span>
          <select value={f.method} onChange={(e) => set("method", (e.target as HTMLSelectElement).value)}>
            <option value="icmp">icmp</option>
            <option value="tcp">tcp</option>
          </select>
        </label>
        <label class="field">
          <span>探测目标（1-4 个 IPv4，空格分隔）</span>
          <input value={f.targetsText} onInput={(e) => set("targetsText", (e.target as HTMLInputElement).value)} />
        </label>
        <label class="field">
          <span>间隔（ms，200-60000）</span>
          <input type="number" min={200} max={60000} value={f.intervalMS} onInput={(e) => set("intervalMS", Number((e.target as HTMLInputElement).value))} />
        </label>
        <label class="field">
          <span>单次超时（ms，必须小于间隔）</span>
          <input type="number" min={100} max={59000} value={f.timeoutMS} onInput={(e) => set("timeoutMS", Number((e.target as HTMLInputElement).value))} />
        </label>
        <label class="field">
          <span>失败阈值（次）</span>
          <input type="number" min={1} max={20} value={f.failThreshold} onInput={(e) => set("failThreshold", Number((e.target as HTMLInputElement).value))} />
        </label>
        <label class="field">
          <span>恢复阈值（次）</span>
          <input type="number" min={1} max={20} value={f.recoverThreshold} onInput={(e) => set("recoverThreshold", Number((e.target as HTMLInputElement).value))} />
        </label>
        <label class="field">
          <span>回切延迟 hold_down（秒）</span>
          <input type="number" min={0} max={3600} value={f.holdDownS} onInput={(e) => set("holdDownS", Number((e.target as HTMLInputElement).value))} />
        </label>
        <label class="field">
          <span>回切模式</span>
          <select value={f.switchback} onChange={(e) => set("switchback", (e.target as HTMLSelectElement).value)}>
            {SWITCHBACK_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p class="muted small">
        {SWITCHBACK_OPTIONS.find((o) => o.value === f.switchback)?.help}
        {" "}检测耗时 ≈ 间隔 × 失败阈值（默认 1s×3=3s），S2 要求故障后 5s 内完成切换。
      </p>

      <h3>全候选不可用时（on_all_down）</h3>
      <div class="radios">
        {ON_ALL_DOWN_OPTIONS.map((o) => (
          <label key={o.value} class={`radio${f.onAllDown === o.value ? " selected" : ""}`}>
            <input
              type="radio"
              name="on_all_down"
              value={o.value}
              checked={f.onAllDown === o.value}
              onChange={() => set("onAllDown", o.value)}
            />
            <span>
              <strong>{o.label}</strong>
              <div class="muted small">{o.help}</div>
            </span>
          </label>
        ))}
      </div>

      <div class="row" style={{ marginTop: 12 }}>
        <Action onClick={props.onSave} busy={busy} primary title="只改库并返回 plan_hash（内核未改）">
          保存
        </Action>
        <button
          type="button"
          class="btn"
          disabled={busy}
          title="用当前表单（含未保存改动）预览规则集（只读，不需要写权限）"
          onClick={props.onPreview}
        >
          预览
        </button>
        <Action onClick={props.onApply} busy={busy} disabled={!props.canApply || !props.hash} title={props.applyReason || "装载全量规则集"}>
          应用规则集
        </Action>
        <button type="button" class="btn ghost" onClick={props.onCancel} disabled={busy}>
          关闭编辑器
        </button>
      </div>
      {!props.canApply && <div class="notice fail">已禁用「应用」：{props.applyReason}</div>}
      {props.canApply && !props.hash && <p class="muted small">先「预览」拿到 plan_hash 才能应用（保存本身不算预览）。</p>}
      <p class="muted small" style={{ marginBottom: 0 }}>
        本表单不含任何密钥字段：策略只描述"哪些流量走哪个出口"，隧道私钥只存在于实例配置里。
      </p>
    </div>
  );
}

// PreviewCard 展示"这次会动什么"：摘要 + nft 前 N 行 + ip ops + 警告。
function PreviewCard({ pv, nameOf }: { pv: api.PolicyPreview; nameOf: (id: string) => string }) {
  const s = pv.summary;
  const truncated = (pv.nft_total_lines ?? 0) > (pv.nft?.length ?? 0);
  return (
    <div class="card">
      <div class="card-head">
        <h2>规则集预览</h2>
        {pv.plan_hash && <span class="mono muted">hash={pv.plan_hash.slice(0, 16)}…</span>}
        {pv.pending && <span class="badge warn">待应用</span>}
      </div>
      {s && (
        <>
          <div class="chips">
            <span class="badge">output 链 {s.rules_out} 条</span>
            <span class="badge">forward 链 {s.rules_pre} 条</span>
            <span class="badge">集合 {s.sets} 个</span>
            <span class="badge">ip 变更 {s.ip_ops} 条</span>
            <span class={`badge ${s.in_ruleset ? "ok" : "warn"}`}>{s.in_ruleset ? `本策略已进规则集（${s.rule_comment}）` : "本策略未进规则集（可能已停用）"}</span>
          </div>
          {s.tunnels.length > 0 && (
            <table class="table">
              <thead>
                <tr>
                  <th>隧道</th>
                  <th>接口</th>
                  <th>mark</th>
                  <th>表</th>
                  <th>masquerade</th>
                </tr>
              </thead>
              <tbody>
                {s.tunnels.map((t) => (
                  <tr key={t.profile_id}>
                    <td>{nameOf(t.profile_id)}</td>
                    <td class="mono">{t.iface}</td>
                    <td class="mono">{t.mark}</td>
                    <td class="mono">{t.table}</td>
                    <td>
                      <Badge status={t.masquerade ? "ok" : "warn"}>{t.masquerade ? "NAT" : "保留源地址（站点）"}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
      {pv.warnings && pv.warnings.length > 0 && <ErrorBox issues={pv.warnings} />}
      {pv.issues && pv.issues.length > 0 && <ErrorBox issues={pv.issues} />}
      <h3>规则集文本（前 {pv.nft?.length ?? 0} 行{truncated ? `，共 ${pv.nft_total_lines} 行 / ${pv.nft_bytes} 字节` : ""}）</h3>
      <pre class="code">{(pv.nft ?? []).join("\n") || "（无内容）"}</pre>
      <h3>将要执行的 ip 命令</h3>
      <pre class="code">{(pv.ops ?? []).join("\n") || "（无命令）"}</pre>
      <p class="muted small" style={{ marginBottom: 0 }}>
        预览只做纯计算：不落盘、不跑命令、不改库。规则集文本里没有任何密钥材料。
      </p>
    </div>
  );
}

// GlobalPreviewCard 展示**全局**预览（POST /routing/preview）：没有打开编辑器时，
// 这份就是点「应用」会装载的全量规则集 —— 同一个 Plan 实现算出的同一个哈希。
function GlobalPreviewCard({ pv, nameOf }: { pv: api.RoutingPreview; nameOf: (id: string) => string }) {
  return (
    <div class="card">
      <div class="card-head">
        <h2>规则集预览（全量）</h2>
        <span class="mono muted">hash={pv.hash.slice(0, 16)}…</span>
      </div>
      <div class="chips">
        <span class="badge">{pv.rule_count} 条规则</span>
        <span class="badge">{pv.tunnels.length} 条隧道</span>
        <span class="badge">{pv.ops.length} 条 ip 变更</span>
      </div>
      {pv.tunnels.length > 0 && (
        <table class="table">
          <thead>
            <tr>
              <th>隧道</th>
              <th>接口</th>
              <th>mark</th>
              <th>表</th>
            </tr>
          </thead>
          <tbody>
            {pv.tunnels.map((t) => (
              <tr key={t.profile_id}>
                <td>{nameOf(t.profile_id)}</td>
                <td class="mono">{t.iface}</td>
                <td class="mono">{t.mark}</td>
                <td class="mono">{t.table}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {pv.warnings.length > 0 && <ErrorBox issues={pv.warnings} />}
      <h3>将要执行的 ip 命令</h3>
      <pre class="code">{pv.ops.join("\n") || "（无命令）"}</pre>
      <p class="muted small" style={{ marginBottom: 0 }}>
        全局预览只做纯计算：不落盘、不装载、不改库。上面这个 hash 就是「应用」会装载的那一份。
      </p>
    </div>
  );
}
