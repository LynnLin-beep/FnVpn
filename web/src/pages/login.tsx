import { useState } from "preact/hooks";
import * as api from "../api";
import { ErrorBox } from "../ui";

export function Login({ onDone }: { onDone: (m: api.Me) => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: Event) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      onDone(await api.login(pw));
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="boot">
      <form class="card login" onSubmit={submit}>
        <h1 class="login-title">fnosvpn</h1>
        <p class="muted" style={{ marginTop: 0 }}>
          多协议 VPN 中枢 · 管理控制台
        </p>
        <label class="field">
          <span>管理员口令</span>
          <input
            type="password"
            value={pw}
            autoFocus
            autoComplete="current-password"
            placeholder="管理员口令"
            onInput={(e) => setPw((e.target as HTMLInputElement).value)}
          />
        </label>
        <ErrorBox err={err} />
        <button class="btn primary wide" type="submit" disabled={busy || pw === ""}>
          {busy ? "验证中…" : "进入"}
        </button>
        <p class="muted small" style={{ marginBottom: 0 }}>
          连续输错会临时锁定该来源地址。口令只以 argon2id 哈希存库；
          遗忘后可用 <code class="mono">sudo fnosvpn admin reset-password</code> 重置。
        </p>
      </form>
    </div>
  );
}
