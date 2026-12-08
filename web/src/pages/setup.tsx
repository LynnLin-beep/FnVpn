import { useState } from "preact/hooks";
import * as api from "../api";
import { ErrorBox } from "../ui";

// Setup 是**首次进入**的第一屏：还没设置过管理员口令时，让用户自己决定口令。
//
// 为什么不做成"安装时随机生成再打印"：fnOS 的应用安装输出（TRIM_TEMP_LOGFILE）
// 在真机上并不弹出给用户看，随机口令等于把用户锁在门外（0.1.x 的真机反馈）。
// 让用户设置也顺带解决了"口令强度"这件事：这里要求 ≥ minLen，并在前后端同源提示。
export function Setup({ minLen, onDone }: { minLen: number; onDone: (m: api.Me) => void }) {
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  const tooShort = pw.length > 0 && pw.length < minLen;
  const mismatch = confirm.length > 0 && confirm !== pw;
  const ready = pw.length >= minLen && confirm === pw && !busy;

  async function submit(e: Event) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setErr(null);
    try {
      onDone(await api.setup(pw, confirm));
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="boot">
      <form class="card login" onSubmit={submit}>
        <h1 class="login-title">设置管理员口令</h1>
        <p class="muted" style={{ marginTop: 0 }}>
          第一次使用 FnVPN，请先设置管理员口令。之后每次进入只需输入它。
        </p>
        <label class="field">
          <span>新口令（至少 {minLen} 位）</span>
          <input
            type="password"
            value={pw}
            autoFocus
            autoComplete="new-password"
            onInput={(e) => setPw((e.target as HTMLInputElement).value)}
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
        {tooShort && <p class="notice warn small">口令至少 {minLen} 位</p>}
        {mismatch && <p class="notice warn small">两次输入不一致</p>}
        <ErrorBox err={err} />
        <button class="btn primary wide" type="submit" disabled={!ready}>
          {busy ? "保存中…" : "保存并进入"}
        </button>
        <p class="muted small" style={{ marginBottom: 0 }}>
          口令只以 argon2id 哈希存库，遗忘后可执行
          <code class="mono"> sudo fnosvpn admin reset-password --config … </code> 重置。
        </p>
      </form>
    </div>
  );
}
