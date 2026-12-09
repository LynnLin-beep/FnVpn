import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { Action, Badge, ErrorBox, ReadOnlyHint } from "../ui";

export function Doctor() {
  const [doc, setDoc] = useState<api.DoctorReport | null>(null);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [installed, setInstalled] = useState<string[]>([]);

  useEffect(() => {
    api.doctor().then(setDoc).catch((e) => setErr(api.toApiError(e)));
  }, []);

  // 缺依赖时的一键安装：只提交体检里报告为缺失、且在白名单内的包。
  const missing = (doc?.checks ?? [])
    .filter((c) => c.id === "openvpn-binary" || c.id === "ikev2-strongswan")
    .filter((c) => c.status === "fail" || c.status === "warn")
    .map((c) => (c.id === "openvpn-binary" ? "openvpn" : "strongswan"));

  async function install() {
    if (missing.length === 0) return;
    setBusy(true);
    setErr(null);
    try {
      const res = await api.installDeps(missing);
      setInstalled(res.installed ?? []);
      setDoc(await api.doctor());
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="stack">
      <ReadOnlyHint />
      <div class="card">
        <div class="card-head">
          <h2>环境体检</h2>
          {doc && <Badge status={doc.overall}>{doc.overall}</Badge>}
          {doc?.simulated && <span class="badge warn">模拟数据</span>}
        </div>
        <p class="muted" style={{ marginTop: 0 }}>
          体检只读、不修改任何系统状态；每项的「建议」写的是这台机器上缺少什么。
        </p>
        <ErrorBox err={err} />
        {missing.length > 0 && (
          <div class="notice warn">
            缺少依赖：{missing.join("、")}。
            <Action onClick={install} busy={busy}>一键安装</Action>
          </div>
        )}
        {installed.length > 0 && <p class="notice ok small">已安装：{installed.join("、")}（体检已刷新）</p>}
        {!doc && !err && <p class="muted">读取中…</p>}
        {doc && (
          <>
            <table class="table">
              <thead>
                <tr>
                  <th>项目</th>
                  <th>状态</th>
                  <th>说明</th>
                  <th>建议</th>
                </tr>
              </thead>
              <tbody>
                {doc.checks.map((c) => (
                  <tr key={c.id}>
                    <td>
                      {c.title}
                      <div class="muted small mono">{c.id}</div>
                    </td>
                    <td>
                      <Badge status={c.status}>{c.status}</Badge>
                    </td>
                    <td class="muted">{c.detail}</td>
                    <td class="muted">{c.hint || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p class="muted small" style={{ marginBottom: 0 }}>
              生成于 {doc.generated_at}
              {doc.simulated && " · DryRun 下部分检查用模拟结果代替真实探测"}
            </p>
          </>
        )}
      </div>
    </div>
  );
}
