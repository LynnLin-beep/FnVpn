import { useState } from "preact/hooks";
import * as api from "../api";
import { ErrorBox } from "../ui";
import { useSession } from "../session";

// Settings 是账号相关的设置。目前只有"修改口令"一件事，但位置留出来，
// 后面 OpenVPN / IKEv2 的全局开关也会落到这一页。
export function Settings({ usingDefault, onPasswordChanged }: {
  usingDefault: boolean;
  onPasswordChanged: () => void;
}) {
  const sess = useSession();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  const mismatch = confirm.length > 0 && confirm !== next;
  const ready = cur !== "" && next.length >= 3 && next === confirm && !busy;

  async function submit(e: Event) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setErr(null);
    setDone(false);
    try {
      await api.changePassword(cur, next);
      setCur("");
      setNext("");
      setConfirm("");
      setDone(true);
      onPasswordChanged();
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="card">
      <h2 style={{ marginTop: 0 }}>设置</h2>
      {usingDefault && (
        <div class="notice warn">
          正在使用<strong>默认口令 111</strong>。任何能访问控制台的人都能登录，请立即修改。
        </div>
      )}
      <form onSubmit={submit} style={{ maxWidth: 420 }}>
        <h3>修改管理员口令</h3>
        <label class="field">
          <span>当前口令</span>
          <input
            type="password"
            value={cur}
            autoComplete="current-password"
            onInput={(e) => setCur((e.target as HTMLInputElement).value)}
          />
        </label>
        <label class="field">
          <span>新口令（至少 3 位）</span>
          <input
            type="password"
            value={next}
            autoComplete="new-password"
            onInput={(e) => setNext((e.target as HTMLInputElement).value)}
          />
        </label>
        <label class="field">
          <span>再输一次</span>
          <input
            type="password"
            value={confirm}
            autoComplete="new-password"
            onInput={(e) => setConfirm((e.target as HTMLInputElement).value)}
          />
        </label>
        {mismatch && <p class="notice warn small">两次输入不一致</p>}
        <ErrorBox err={err} />
        {done && <p class="notice ok small">口令已更新，界面上的默认口令警示已解除。</p>}
        <button class="btn primary" type="submit" disabled={!ready || sess.readonly}>
          {busy ? "保存中…" : "保存新口令"}
        </button>
        {sess.readonly && <p class="muted small">只读会话不能改口令。</p>}
      </form>
    </div>
  );
}
