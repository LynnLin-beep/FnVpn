import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { Badge, ErrorBox, ReadOnlyHint } from "../ui";

export function Doctor() {
  const [doc, setDoc] = useState<api.DoctorReport | null>(null);
  const [err, setErr] = useState<api.ApiError | null>(null);

  useEffect(() => {
    api.doctor().then(setDoc).catch((e) => setErr(api.toApiError(e)));
  }, []);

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
