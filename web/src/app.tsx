import { useEffect, useState } from "preact/hooks";
import * as api from "./api";
import { SessionContext, type Session } from "./session";
import { Login } from "./pages/login";
import { Settings } from "./pages/settings";
import { Setup } from "./pages/setup";
import { Dashboard } from "./pages/dashboard";
import { Profiles } from "./pages/profiles";
import { ProfilePage } from "./pages/profile";
import { Doctor } from "./pages/doctor";
import { Policies } from "./pages/policies";
import { Routing } from "./pages/routing";
import { useRoutingGate } from "./gate";

type Route = { name: string; id?: string };

// 路由刻意用 hash：SPA 只有一个入口 HTML，不需要服务端 history 回退规则
// （管理面永远只部署在 127.0.0.1 或可信反向代理之后，越少假设越好）。
function parse(): Route {
  const h = location.hash.replace(/^#\/?/, "");
  const [name, id] = h.split("/");
  return { name: name || "dashboard", id };
}

// RoutingBanner 是全局安全条（P2）：规则集状态不可信时**必须**在每一页都看得见。
//
// 为什么放在全局条而不是只在策略页：用户可能在实例页点「应用」，
// 也可能只是打开概览想知道"现在这台机器的分流规则是不是被应用过"。
// 判据与策略页的按钮共用 applyBlockReason（一个纯函数），不会出现
// "横幅说不可信、按钮却能点"这种自相矛盾的界面。
//
// 只渲染"不可信"这一档：正常状态不额外占位（否则每页多一条常驻噪声）。
function RoutingBanner() {
  const gate = useRoutingGate();
  useEffect(() => {
    // 路由切换时重取一次：apply 之后 banner 才会同步（不做轮询，避免无谓请求）。
    const onHash = () => gate.refresh();
    addEventListener("hashchange", onHash);
    return () => removeEventListener("hashchange", onHash);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  if (gate.err) {
    // 读不到状态本身就是"不可信"：同样红条，但说明是读取失败而不是有风险。
    return (
      <div class="notice fail global-banner">
        规则集状态读取失败（{gate.err.code}）：{gate.err.message} —— 应用按钮已禁用。
      </div>
    );
  }
  const st = gate.state;
  if (!st) return null;
  if (!st.observed) {
    return (
      <div class="notice fail global-banner">
        规则集状态不可信（未观测到 nft/ip 现状）：已禁用应用。<a href="#/routing">去路由自检页</a>
      </div>
    );
  }
  if (st.risks.length > 0) {
    return (
      <div class="notice fail global-banner">
        规则集状态不可信：现状快照有 {st.risks.length} 条已知缺口，已禁用应用。
        <a href="#/routing">查看 risks</a>
      </div>
    );
  }
  return null;
}

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  // state 为 null = 还没问到"是否需要设置口令"；先问它，再决定第一屏。
  const [authState, setAuthState] = useState<api.AuthState | null>(null);
  // 是否仍在使用默认口令（111）：为真时全局条与设置页都要警示。
  const [usingDefault, setUsingDefault] = useState(false);
  // 启动探测失败：**不能**再静默渲染登录页 —— 那会让"请求打到了错误前缀（404）"
  // 伪装成"未登录"，用户输入口令后收到 404 not_found，根本无从判断问题在哪。
  const [bootErr, setBootErr] = useState<api.ApiError | null>(null);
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
    // 先取引导态：没设置过口令时 me() 必然 401，直接渲染登录页会让用户
    // 卡在"不知道用什么口令"，所以顺序是 state → (setup | me)。
    api
      .authState()
      .then(async (st) => {
        setAuthState(st);
        setUsingDefault(!!st.default_password);
        if (st.needs_setup) {
          setAuthed(false);
          return;
        }
        try {
          setSess(await api.me());
          setAuthed(true);
        } catch {
          setAuthed(false);
        }
      })
      .catch((e) => {
        setBootErr(api.toApiError(e));
        setAuthed(false);
      });
    return () => removeEventListener("hashchange", onHash);
  }, []);

  if (authed === null) return <div class="boot muted">加载中…</div>;
  // 探测失败（404/网络）且不是"未登录"：给出可诊断的说明，而不是登录表单。
  if (bootErr && (bootErr.status === 404 || bootErr.code === "NETWORK_ERROR" || bootErr.status === 0)) {
    return (
      <div class="boot">
        <div class="card">
          <h2 style={{ marginTop: 0 }}>无法连接到管理服务</h2>
          <p class="notice fail">
            {bootErr.status === 404 ? "请求被路由到了不认识的前缀（HTTP 404）" : bootErr.message}
          </p>
          <p class="muted small mono">
            页面路径：{location.pathname}
            <br />
            请求基址：{api.API_BASE || "（站点根）"}
          </p>
          <p class="muted small">
            常见原因：通过网关子路径打开，但网关只代理了部分路径。请改用桌面上的
            <strong>「FnVPN（独立端口）」</strong>入口（http://NAS地址:8099），或把这段信息发给维护者。
          </p>
          <button class="btn" type="button" onClick={() => location.reload()}>
            重新加载
          </button>
        </div>
      </div>
    );
  }
  if (authState?.needs_setup) {
    return (
      <Setup
        minLen={authState.min_password_len}
        onDone={(m) => {
          setAuthState({ ...authState, needs_setup: false });
          setUsingDefault(false);
          setSess(m);
          setAuthed(true);
        }}
      />
    );
  }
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
            <a href="#/policies" class={route.name === "policies" ? "active" : ""}>
              分流策略
            </a>
            <a href="#/routing" class={route.name === "routing" ? "active" : ""}>
              路由自检
            </a>
            <a href="#/doctor" class={route.name === "doctor" ? "active" : ""}>
              体检
            </a>
            <a href="#/settings" class={route.name === "settings" ? "active" : ""}>
              设置
            </a>
          </nav>
          {/* 登出不是业务写操作：只读会话也可以退出（否则用户被永久困在只读界面）。 */}
          <button type="button" class="btn ghost" onClick={logout} title="结束本会话">
            退出
          </button>
        </header>

        {usingDefault && (
          <div class="notice warn global-banner">
            正在使用<strong>默认口令 111</strong>：请到<a href="#/settings">设置</a>修改，或任何能访问本机的人都能登录。
          </div>
        )}

        <RoutingBanner />

        {route.name === "dashboard" && <Dashboard />}
        {route.name === "profiles" && !route.id && <Profiles />}
        {route.name === "profiles" && !!route.id && <ProfilePage id={route.id} />}
        {route.name === "policies" && <Policies />}
        {route.name === "routing" && <Routing />}
        {route.name === "doctor" && <Doctor />}
        {route.name === "settings" && (
          <Settings usingDefault={usingDefault} onPasswordChanged={() => setUsingDefault(false)} />
        )}
        {!["dashboard", "profiles", "policies", "routing", "doctor", "settings"].includes(route.name) && (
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
