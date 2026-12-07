import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { setFlash } from "../flash";
import { Badge, ErrorBox, Notice, ReadOnlyHint, Action } from "../ui";
import { useSession } from "../session";

function markHex(mark: number): string {
  return "0x" + (mark || 0).toString(16);
}

// describeProbe 把三态观测翻成一句人话。
// 关键：unobserved 表示"我们没拿到可信观测"，绝不能显示成"隧道不存在"。
function describeProbe(p?: api.ProbeStatus): { text: string; status: string } {
  if (!p) return { text: "尚未观测", status: "warn" };
  if (p.unobserved) return { text: "未观测（DryRun 未注入真实输出）", status: "warn" };
  if (p.present) return { text: "已观测到接口", status: "ok" };
  return { text: "观测到接口不存在", status: "fail" };
}

export function ProfilePage({ id }: { id: string }) {
  const { readonly } = useSession();
  const [profile, setProfile] = useState<api.Profile | null>(null);
  const [status, setStatus] = useState<api.ProfileStatus | null>(null);
  const [peers, setPeers] = useState<api.Peer[]>([]);
  const [plan, setPlan] = useState<api.Plan | null>(null);
  const [peerName, setPeerName] = useState("");
  const [peerEndpoint, setPeerEndpoint] = useState("");
  const [newPeer, setNewPeer] = useState<api.NewPeer | null>(null);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [peerErr, setPeerErr] = useState<api.ApiError | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function loadProfile() {
    const p = await api.getProfile(id);
    setProfile(p);
    return p;
  }

  // 观测失败（502 PROBE_UNKNOWN）不是页面级错误：如实提示"未观测"，
  // 但实例本身的信息照常可用。
  async function loadStatus() {
    try {
      setStatus(await api.status(id));
    } catch (e) {
      const ae = api.toApiError(e);
      setStatus({
        profile_id: id,
        state: "unknown",
        probe: { present: false, unobserved: true, simulated: false },
      });
      setNotice(`状态观测失败（${ae.code}）：${ae.message}`);
    }
  }

  async function refresh() {
    try {
      await loadProfile();
      await Promise.all([loadStatus(), api.listPeers(id).then(setPeers)]);
    } catch (e) {
      setErr(api.toApiError(e));
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  async function doPlan(): Promise<api.Plan | null> {
    try {
      const p = await api.planProfile(id);
      setPlan(p);
      setErr(null);
      return p;
    } catch (e) {
      setErr(api.toApiError(e));
      return null;
    }
  }

  // 应用 = 先 plan 拿 hash，再 apply 带 plan_hash。
  // 若期间配置变了（409 PLAN_STALE），自动重新 plan 并提示"已刷新预览"——
  // 绝不偷偷用新计划执行（用户看到的必须是执行的）。
  async function doApply() {
    setBusy(true);
    setNotice("");
    setErr(null);
    try {
      let current = plan ?? (await doPlan());
      if (!current) return;
      try {
        await api.applyProfile(id, current.hash);
      } catch (e) {
        const ae = api.toApiError(e);
        if (ae.code === "PLAN_STALE") {
          const fresh = await doPlan();
          setNotice(
            fresh
              ? `配置已变化，已刷新预览（新哈希 ${fresh.hash.slice(0, 8)}…），请确认后再次点击应用。`
              : "配置已变化，刷新预览失败，请手动点「预览变更」。",
          );
          return;
        }
        throw e;
      }
      setPlan(null);
      setNotice("已应用：磁盘与（模拟的）内核已切到这一代配置。");
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function toggle(enable: boolean) {
    setBusy(true);
    setNotice("");
    setErr(null);
    try {
      if (enable) await api.enableProfile(id);
      else await api.disableProfile(id);
      setPlan(null);
      setNotice(enable ? "已启动。" : "已停止。");
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  // 删除实例：不可撤销，而且会**先停掉接口**——把这两件事写进确认文案，
  // 别让用户在"只是想清掉一条记录"的预期下打断一条正在用的隧道。
  // 编号不回收：删了之后新实例会拿下一个号，这一点必须说清（否则用户会反复删除重建试号）。
  async function removeProfile() {
    if (!profile) return;
    const ok = confirm(
      `删除实例「${profile.name}」？\n\n将停止并删除配置，隧道编号不回收。\n此操作不可撤销。`,
    );
    if (!ok) return;
    setBusy(true);
    setNotice("");
    setErr(null);
    try {
      await api.deleteProfile(id);
      // 详情页的对象已经不存在了：回到列表页，并用一次性提示说明删掉了什么。
      setFlash(`实例「${profile.name}」已删除（隧道编号 ${profile.table_id} 不回收）。`);
      location.hash = "#/profiles";
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function rollback() {
    setBusy(true);
    setNotice("");
    setErr(null);
    try {
      const r = await api.rollbackProfile(id);
      setPlan(null);
      setNotice(`已回滚到上一代配置（${r.hash.slice(0, 8)}…）。`);
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function addPeer() {
    setBusy(true);
    setPeerErr(null);
    setNewPeer(null);
    try {
      const created = await api.createPeer(id, peerName.trim(), peerEndpoint);
      // 只在此刻展示：P1 不持久化客户端私钥，/bundle 恒 501。
      setNewPeer(created);
      setPeerName("");
      setPeerEndpoint("");
      await refresh();
    } catch (e) {
      setPeerErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function removePeer(pid: string, pname: string) {
    if (!confirm(`删除对端「${pname}」？已下发的配置会立刻失效，且无法从控制台重新取回。`)) return;
    setBusy(true);
    setPeerErr(null);
    try {
      await api.deletePeer(id, pid);
      await refresh();
    } catch (e) {
      setPeerErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  if (!profile) {
    return (
      <div class="card">
        <ErrorBox err={err} />
        {!err && <p class="muted">加载中…</p>}
        {err && <a href="#/profiles">返回实例列表</a>}
      </div>
    );
  }

  const probe = describeProbe(status?.probe);
  const spec = (profile.spec ?? {}) as Record<string, unknown>;

  return (
    <div class="stack">
      <ReadOnlyHint />

      <div class="card">
        <div class="card-head">
          <h2>
            <a href="#/profiles" class="muted small">
              ← 实例
            </a>{" "}
            {profile.name}
          </h2>
          <Badge status={profile.state}>{profile.state}</Badge>
          <span class="badge">{profile.role === "server" ? "服务端" : "客户端"}</span>
          {status?.probe.simulated && <span class="badge warn">模拟观测</span>}
        </div>

        <p class="mono muted">
          id={profile.id} iface={profile.iface || "—"} mark={markHex(profile.mark)} table={1000 + (profile.table_id || 0)}{" "}
          gen={profile.generation}
        </p>
        <p class="mono muted">
          protocol={profile.protocol} address={String(spec.address ?? "—")}
          {profile.role === "server" ? ` listen=${String(spec.listen_port ?? "—")}` : ` endpoint=${String(spec.endpoint ?? "—")}`}
          {` mtu=${String(spec.mtu ?? "—")}`}
        </p>

        <p>
          观测：
          <Badge status={probe.status}>{probe.text}</Badge>
          {status?.probe.iface && <span class="mono muted"> {status.probe.iface}</span>}
          {status?.probe.unobserved && (
            <span class="muted small">
              {" "}
              —— 未观测不等于不存在；DryRun 下不会真的读取内核，接了真实数据面后这里才会给出存在性。
            </span>
          )}
        </p>

        {profile.state_reason && <p class="muted">状态说明：{profile.state_reason}</p>}
        {profile.last_error && (
          <div class="errorbox">
            <div class="err-code mono">last_error</div>
            <div class="err-msg">{profile.last_error}</div>
          </div>
        )}

        <ErrorBox err={err} />
        <Notice text={notice} tone={notice.includes("失败") || notice.includes("已刷新") ? "warn" : "ok"} />

        <div class="row">
          <Action onClick={() => doPlan()} busy={busy} title="重新计算变更计划（不写盘、不跑命令）">
            预览变更
          </Action>
          <Action onClick={doApply} busy={busy} primary title="先 plan 再带 plan_hash 应用">
            应用
          </Action>
          <Action onClick={() => toggle(true)} busy={busy}>
            启动
          </Action>
          <Action onClick={() => toggle(false)} busy={busy}>
            停止
          </Action>
          <Action onClick={rollback} busy={busy} danger>
            回滚
          </Action>
          <Action onClick={removeProfile} busy={busy} danger title="停止接口、删除配置并清理快照；隧道编号不回收">
            删除实例
          </Action>
          <button type="button" class="btn ghost" onClick={() => refresh()} disabled={busy}>
            刷新
          </button>
        </div>
        {readonly && <p class="muted small">只读会话：写按钮已禁用（后端同样会 403 READONLY_SESSION）。</p>}
      </div>

      {plan && (
        <div class="card">
          <div class="card-head">
            <h2>变更计划</h2>
            <span class="mono muted">hash={plan.hash.slice(0, 16)}…</span>
          </div>
          {plan.warnings && plan.warnings.length > 0 && (
            <ul class="issue-list">
              {plan.warnings.map((w, n) => (
                <li key={n} class="muted">
                  {w}
                </li>
              ))}
            </ul>
          )}
          <h3>将要写入的文件</h3>
          <table class="table">
            <thead>
              <tr>
                <th>路径</th>
                <th>字节</th>
                <th>权限</th>
              </tr>
            </thead>
            <tbody>
              {plan.files.map((f) => (
                <tr key={f.path}>
                  <td class="mono">{f.path}</td>
                  <td class="mono">{f.bytes}</td>
                  <td class="mono">{f.mode.toString(8)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p class="muted small">文件内容含私钥，控制台刻意不展示。</p>
          <h3>将要执行的命令</h3>
          <pre class="code">{plan.commands.map((c) => c.join(" ")).join("\n") || "（无命令）"}</pre>
        </div>
      )}

      <div class="card">
        <div class="card-head">
          <h2>对端</h2>
          <span class="badge">{peers.length} 个</span>
        </div>
        {peers.length === 0 ? (
          <p class="muted">还没有对端。新增一个即可扫码连接（配置只显示一次）。</p>
        ) : (
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>隧道地址</th>
                <th>公钥</th>
                <th>状态</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {peers.map((x) => (
                <tr key={x.id}>
                  <td>{x.name}</td>
                  <td class="mono">{x.tunnel_ip || "—"}</td>
                  <td class="mono">{x.public_key ? `${x.public_key.slice(0, 12)}…` : "—"}</td>
                  <td>
                    <Badge status={x.revoked ? "fail" : x.enabled ? "ok" : "warn"}>
                      {x.revoked ? "已吊销" : x.enabled ? "启用" : "停用"}
                    </Badge>
                  </td>
                  <td>
                    <Action onClick={() => removePeer(x.id, x.name)} busy={busy} danger>
                      删除
                    </Action>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <div class="row" style={{ marginTop: 12 }}>
          <label class="field grow">
            <span>新对端名称</span>
            <input value={peerName} placeholder="如：我的手机" onInput={(e) => setPeerName((e.target as HTMLInputElement).value)} />
          </label>
          <label class="field grow">
            <span>对外地址（可选）</span>
            <input
              value={peerEndpoint}
              placeholder="留空则用当前访问地址 + 监听端口"
              onInput={(e) => setPeerEndpoint((e.target as HTMLInputElement).value)}
            />
          </label>
          <Action onClick={addPeer} busy={busy} primary disabled={peerName.trim() === ""} title="生成客户端配置与二维码">
            生成配置
          </Action>
        </div>
        <ErrorBox err={peerErr} issues={peerErr?.issues} />

        {newPeer && (
          <div class="newpeer">
            <p class="warn-line">
              <strong>只显示一次</strong>：这份配置与二维码里含客户端私钥与预共享密钥，刷新页面后无法再取回。
              请立刻扫码或保存。P1 不支持重复导出（<code class="mono">/bundle</code> 返回 501）。
            </p>
            <div class="newpeer-body">
              {newPeer.qr_png && <img class="qr" alt="客户端配置二维码" src={newPeer.qr_png} width={280} height={280} />}
              <div class="grow">
                <p class="mono muted">
                  {newPeer.name} · {newPeer.tunnel_ip} · {newPeer.endpoint}
                </p>
                <pre class="code">{newPeer.config_text}</pre>
              </div>
            </div>
            <div class="row">
              <button type="button" class="btn" onClick={() => setNewPeer(null)}>
                我已保存，关闭
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
