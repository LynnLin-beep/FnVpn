import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { Badge, ErrorBox } from "../ui";
import { useSession } from "../session";

export function Dashboard() {
  const { dry_run } = useSession();
  const [profiles, setProfiles] = useState<api.Profile[] | null>(null);
  const [doc, setDoc] = useState<api.DoctorReport | null>(null);
  const [err, setErr] = useState<api.ApiError | null>(null);

  useEffect(() => {
    api.listProfiles().then(setProfiles).catch((e) => setErr(api.toApiError(e)));
    api.doctor().then(setDoc).catch(() => {});
  }, []);

  const bad = doc ? doc.checks.filter((c) => c.status === "fail" || c.status === "warn") : [];

  return (
    <div class="stack">
      <div class="card">
        <div class="card-head">
          <h2>环境体检</h2>
          {doc && <Badge status={doc.overall}>{doc.overall}</Badge>}
          {doc?.simulated && <span class="badge warn">模拟数据</span>}
        </div>
        <ErrorBox err={err} />
        {!doc && <p class="muted">读取中…</p>}
        {doc && (
          <>
            <div class="chips">
              {doc.checks.map((c) => (
                <span class={`badge ${c.status === "ok" ? "ok" : c.status === "fail" ? "fail" : "warn"}`} title={c.hint || c.detail}>
                  {c.title}
                </span>
              ))}
            </div>
            <p class="muted" style={{ marginBottom: 0 }}>
              {bad.length === 0 ? (
                <>全部通过。<a href="#/doctor">查看明细</a></>
              ) : (
                <>
                  有 {bad.length} 项需要关注：{bad.map((c) => c.title).join("、")}。
                  <a href="#/doctor">查看明细与建议</a>
                </>
              )}
            </p>
          </>
        )}
      </div>

      <div class="card">
        <div class="card-head">
          <h2>实例</h2>
          <a href="#/profiles" class="btn">
            新建实例
          </a>
        </div>
        {!profiles && <p class="muted">读取中…</p>}
        {profiles && profiles.length === 0 && (
          <p class="muted">
            还没有实例。<a href="#/profiles">新建一个 WireGuard 服务端</a>，手机就能连回 NAS。
          </p>
        )}
        {profiles && profiles.length > 0 && (
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>协议</th>
                <th>角色</th>
                <th>状态</th>
                <th>接口</th>
                <th>地址</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => {
                const spec = (p.spec ?? {}) as Record<string, unknown>;
                return (
                  <tr key={p.id}>
                    <td>
                      <a href={`#/profiles/${p.id}`}>{p.name}</a>
                      {p.state_reason && <div class="muted small">{p.state_reason}</div>}
                    </td>
                    <td>{p.protocol}</td>
                    <td>{p.role === "server" ? "服务端" : "客户端"}</td>
                    <td>
                      <Badge status={p.state}>{p.state}</Badge>
                    </td>
                    <td class="mono">{p.iface || "—"}</td>
                    <td class="mono">{String(spec.address ?? "—")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        {dry_run && profiles && profiles.length > 0 && (
          <p class="muted small" style={{ marginBottom: 0 }}>
            状态值来自库里的记账，不代表内核现状；真实接口状态见实例详情页的「观测」。
          </p>
        )}
      </div>
    </div>
  );
}
