import { useEffect, useState } from "preact/hooks";
import * as api from "./api";
import { SessionContext, type Session } from "./session";
import { Login } from "./pages/login";
import { Dashboard } from "./pages/dashboard";
import { Profiles } from "./pages/profiles";
import { ProfilePage } from "./pages/profile";
import { Doctor } from "./pages/doctor";

type Route = { name: string; id?: string };

// 路由刻意用 hash：SPA 只有一个入口 HTML，不需要服务端 history 回退规则
// （管理面永远只部署在 127.0.0.1 或可信反向代理之后，越少假设越好）。
function parse(): Route {
  const h = location.hash.replace(/^#\/?/, "");
  const [name, id] = h.split("/");
  return { name: name || "dashboard", id };
}

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [sess, setSess] = useState<api.Me | null>(null);
  const [route, setRoute] = useState<Route>(parse());

  useEffect(() => {
    const onHash = () => setRoute(parse());
    addEventListener("hashchange", onHash);
    // 401 一律回到登录页（会话过期、Cookie 被清、库被重置都会走到这里）。
    api.setUnauthorizedHandler(() => {
      setSess(null);
      setAuthed(false);
    });
    api
      .me()
      .then((m) => {
        setSess(m);
        setAuthed(true);
      })
      .catch(() => setAuthed(false));
    return () => removeEventListener("hashchange", onHash);
  }, []);

  if (authed === null) return <div class="boot muted">加载中…</div>;
  if (!authed || !sess) {
    return (
      <Login
        onDone={(m) => {
          setSess(m);
          setAuthed(true);
        }}
      />
    );
  }

  const session: Session = { readonly: sess.readonly, dry_run: sess.dry_run, version: sess.version };

  async function logout() {
    try {
      await api.logout();
    } finally {
      setSess(null);
      setAuthed(false);
    }
  }

  return (
    <SessionContext.Provider value={session}>
      <div class="shell">
        <header class="globalbar">
          <strong class="brand">fnosvpn</strong>
          <span class="muted mono">{sess.version}</span>
          {sess.dry_run && (
            <span class="sim" title="exec_mode=dry-run：命令不会真的执行，文件写在影子根下">
              模拟模式 · 未接真实数据面
            </span>
          )}
          {sess.readonly && <span class="badge warn">只读会话</span>}
          <nav class="nav">
            <a href="#/dashboard" class={route.name === "dashboard" ? "active" : ""}>
              概览
            </a>
            <a href="#/profiles" class={route.name === "profiles" ? "active" : ""}>
              实例
            </a>
            <a href="#/doctor" class={route.name === "doctor" ? "active" : ""}>
              体检
            </a>
          </nav>
          <button
            type="button"
            class="btn ghost"
            onClick={logout}
            disabled={sess.readonly}
            title={sess.readonly ? "只读会话不能登出（后端要求写权限）" : "结束本会话"}
          >
            退出
          </button>
        </header>

        {route.name === "dashboard" && <Dashboard />}
        {route.name === "profiles" && !route.id && <Profiles />}
        {route.name === "profiles" && !!route.id && <ProfilePage id={route.id} />}
        {route.name === "doctor" && <Doctor />}
        {!["dashboard", "profiles", "doctor"].includes(route.name) && (
          <div class="card">
            <h3 style={{ marginTop: 0 }}>页面不存在</h3>
            <p class="muted">
              没有名为 <code class="mono">{route.name}</code> 的页面。<a href="#/dashboard">回到概览</a>
            </p>
          </div>
        )}
      </div>
    </SessionContext.Provider>
  );
}
