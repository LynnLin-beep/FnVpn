import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { setFlash } from "../flash";
import { Badge, ErrorBox, Notice, ReadOnlyHint, Action } from "../ui";
import { useSession } from "../session";
import { splitList } from "./policies.logic";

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
  // 对端类型与站点网段：kind=site + allowed_cidrs 才是「站点到站点」。
  // 这两个输入只描述"远端有哪些 LAN 网段"，与密钥材料无关。
  const [peerKind, setPeerKind] = useState("device");
  const [peerCIDRs, setPeerCIDRs] = useState("");
  // history 记录最近一次写操作有没有把**站点网段历史**写回库。
  // 它是"下一代撤销陈旧主表路由"的唯一依据：没记住不会让当前配置失效，
  // 但会让陈旧的 route replace 永远没人撤（黑洞）—— 所以必须显示出来。
  const [history, setHistory] = useState<{ persisted: boolean; error?: string; what: string } | null>(null);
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
        const applied = await api.applyProfile(id, current.hash);
        setHistory({ persisted: applied.history_persisted !== false, error: applied.history_error, what: "应用" });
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
      if (enable) {
        const r = await api.enableProfile(id);
        setHistory({ persisted: r.history_persisted !== false, error: r.history_error, what: "启动" });
      } else {
        await api.disableProfile(id);
      }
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
      setHistory({ persisted: r.history_persisted !== false, error: r.history_error, what: "回滚" });
      setPlan(null);
      setNotice(`已回滚到上一代配置（${r.hash.slice(0, 8)}…）。`);
      await refresh();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  // no_masquerade 是站点到站点的**语义开关**：true 时服务端不对该实例的流量做 NAT，
  // 对端看到原始源地址（否则对端 LAN 只能看到一个隧道地址，回程与审计全部失真）。
  // 规格变更只落库，内核要等「应用」才换 —— 提示里必须说清这一点。
  async function toggleNoMasquerade(next: boolean) {
    if (!profile) return;
    setBusy(true);
    setErr(null);
    setNotice("");
    try {
      const sp = (profile.spec ?? {}) as Record<string, unknown>;
      // 只回传非敏感字段：私钥不在响应里，也不需要（后端在缺省时沿用原私钥）。
      await api.updateProfileSpec(id, {
        listen_port: sp.listen_port,
        address: sp.address,
        mtu: sp.mtu,
        dns: (sp.dns as string[] | undefined) ?? [],
        no_masquerade: next,
      });
      setNotice(
        next
          ? "已保存「不 NAT」：对端将看到原始源地址。这次只改库，需重新「应用」才进内核。"
          : "已保存「NAT」：对端只会看到隧道地址。这次只改库，需重新「应用」才进内核。",
      );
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
      const created = await api.createPeer(id, {
        name: peerName.trim(),
        kind: peerKind,
        endpoint: peerEndpoint,
        allowed_cidrs: splitList(peerCIDRs),
      });
      // 只在此刻展示：P1 不持久化客户端私钥，/bundle 恒 501。
      setNewPeer(created);
      setPeerName("");
      setPeerEndpoint("");
      setPeerCIDRs("");
      await refresh();
    } catch (e) {
      setPeerErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  // downloadOvpn：把 .ovpn 作为文件保存到本地。
  // OpenVPN 的证书已存库，可反复导出 —— 换机、丢配置都不必删了重建。
  async function downloadOvpn(pid: string, pname: string) {
    setPeerErr(null);
    try {
      const text = await api.downloadPeerOvpn(id, pid);
      const blob = new Blob([text], { type: "application/x-openvpn-profile" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${pname || "fnosvpn"}.ovpn`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setPeerErr(api.toApiError(e));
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
  // 站点对端 = kind=site：只有一个 site 对端才应该出现在「站点到站点」区块里
  // （device 对端是手机/笔记本，它们不宣告远端 LAN 网段）。
  const sitePeers = peers.filter((x) => x.kind === "site");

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

      {profile.role === "server" && (
        <div class="card">
          <div class="card-head">
            <h2>站点到站点</h2>
            <Badge status={spec.no_masquerade ? "ok" : "warn"}>
              {spec.no_masquerade ? "不 NAT（对端看到源地址）" : "NAT（对端只看到隧道地址）"}
            </Badge>
            <a href="#/policies" class="muted small">
              分流策略 →
            </a>
          </div>
          <p class="muted small">
            站点对端宣告的远端网段会被铺成主表路由（<code class="mono">ip route replace &lt;cidr&gt; dev {profile.iface || "fnv-wg*"}</code>），
            让本机 LAN 客户端也能访问对端局域网。网段与本机 LAN 冲突时后端会拒绝保存（<code class="mono">CIDR_OVERLAP</code>）。
          </p>

          <label class="field">
            <span>no_masquerade（不 NAT：保留源地址，对端能看到真实来源）</span>
            <select
              value={spec.no_masquerade ? "1" : "0"}
              disabled={readonly || busy}
              onChange={(e) => toggleNoMasquerade((e.target as HTMLSelectElement).value === "1")}
            >
              <option value="0">关闭（默认）：对端只看到隧道地址</option>
              <option value="1">开启：站点到站点的正解，对端看到原始源地址</option>
            </select>
          </label>
          <p class="muted small">
            开启后本实例的 masquerade 规则会消失（编译期生效）：只有"对端自己知道回程路由"时才该开，
            否则对端 LAN 的回包会找不到 192.168.x.x 的来路。
          </p>

          <h3>对端网段（allowed_cidrs）</h3>
          {sitePeers.length === 0 ? (
            <p class="muted">
              还没有站点对端。在下面的「对端」里新增一个类型为 <code class="mono">site</code> 的对端并填写远端网段。
            </p>
          ) : (
            <table class="table">
              <thead>
                <tr>
                  <th>对端</th>
                  <th>隧道地址</th>
                  <th>远端网段</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                {sitePeers.map((x) => (
                  <tr key={x.id}>
                    <td>{x.name}</td>
                    <td class="mono">{x.tunnel_ip || "—"}</td>
                    <td class="mono small">{(x.allowed_cidrs ?? []).join("、") || <span class="muted">（未宣告：只建隧道地址）</span>}</td>
                    <td>
                      <Badge status={x.revoked ? "fail" : x.enabled ? "ok" : "warn"}>
                        {x.revoked ? "已吊销" : x.enabled ? "启用" : "停用"}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          <h3>站点网段历史（撤销陈旧路由的依据）</h3>
          {!history ? (
            <p class="muted small">
              本次会话还没有应用/启动/回滚记录。只有成功落地之后的历史才会写回库；
              历史没记住不会让当前配置失效，但陈旧路由可能永远没人撤 —— 应用之后这里会明确告诉你结果。
            </p>
          ) : (
            <div class={history.persisted ? "notice ok" : "notice warn"}>
              {history.persisted ? (
                <>上一次「{history.what}」已把站点网段历史写回库（下一代撤销有依据）。</>
              ) : (
                <>
                  上一次「{history.what}」<strong>未能</strong>把站点网段历史写回库
                  {history.error ? `：${history.error}` : "（原因未返回）"}。配置本身已生效，但陈旧的主表路由
                  可能无人撤销 —— 请检查数据库与事件流里的 <code class="mono">router.history_persist_failed</code>。
                </>
              )}
            </div>
          )}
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
                <th>类型</th>
                <th>隧道地址</th>
                <th>远端网段</th>
                <th>公钥</th>
                <th>状态</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {peers.map((x) => (
                <tr key={x.id}>
                  <td>{x.name}</td>
                  <td>
                    <Badge status={x.kind === "site" ? "ok" : ""}>{x.kind === "site" ? "站点" : x.kind === "user" ? "用户" : "设备"}</Badge>
                  </td>
                  <td class="mono">{x.tunnel_ip || "—"}</td>
                  <td class="mono small">
                    {(x.allowed_cidrs ?? []).join("、") || <span class="muted">—</span>}
                  </td>
                  <td class="mono">{x.public_key ? `${x.public_key.slice(0, 12)}…` : "—"}</td>
                  <td>
                    <Badge status={x.revoked ? "fail" : x.enabled ? "ok" : "warn"}>
                      {x.revoked ? "已吊销" : x.enabled ? "启用" : "停用"}
                    </Badge>
                  </td>
                  <td>
                    {profile?.protocol === "openvpn" && (
                      <Action onClick={() => downloadOvpn(x.id, x.name)} busy={busy}>
                        下载 .ovpn
                      </Action>
                    )}{" "}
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
          <label class="field">
            <span>类型</span>
            <select value={peerKind} onChange={(e) => setPeerKind((e.target as HTMLSelectElement).value)}>
              <option value="device">设备（手机/笔记本）</option>
              <option value="site">站点（另一个 NAS/机房）</option>
              <option value="user">用户</option>
            </select>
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
        {peerKind === "site" && (
          <label class="field">
            <span>远端网段（每行一个 CIDR：对端的局域网）</span>
            <textarea
              rows={2}
              value={peerCIDRs}
              placeholder={"192.168.50.0/24"}
              onInput={(e) => setPeerCIDRs((e.target as HTMLTextAreaElement).value)}
            />
          </label>
        )}
        {/* 冲突信息按字段贴在输入下方：CIDR_OVERLAP / S2S_CIDR_CONFLICT 是**保存被拒**的原因，
            只在页面顶部列一遍，用户会以为"点保存没反应"。 */}
        {peerErr?.issues
          ?.filter((i) => (i.field ?? "").startsWith("allowed_cidrs") || i.code === "CIDR_OVERLAP" || i.code === "S2S_CIDR_CONFLICT")
          .map((i, n) => (
            <div key={n} class="field-err">
              <code class="mono">{i.code}</code> {i.message}
              {i.hint && <span class="muted">（{i.hint}）</span>}
            </div>
          ))}
        <ErrorBox err={peerErr} issues={peerErr?.issues} />

        {newPeer && (
          <div class="newpeer">
            <p class="warn-line">
              <strong>只显示一次</strong>：这份配置与二维码里含客户端私钥与预共享密钥，刷新页面后无法再取回。
              请立刻扫码或保存。P1 不支持重复导出（<code class="mono">/bundle</code> 返回 501）。
            </p>
            <div class="newpeer-body">
              {newPeer.qr_png && <img class="qr" alt="客户端配置二维码" src={newPeer.qr_png} width={280} height={280} />}
              {!newPeer.qr_png && newPeer.qr_note && <p class="notice warn small">{newPeer.qr_note}</p>}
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
