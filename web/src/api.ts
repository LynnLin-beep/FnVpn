// API 客户端：与 internal/api 的对外契约一一对应。
//
// 三条硬约束体现在这里：
//   1. 写操作一律带 X-CSRF-Token（token 来自登录响应或 /auth/me）；
//   2. 401 一律回到登录页（通过 setUnauthorizedHandler 挂到 App）；
//   3. 错误信封解析成结构化对象（code/message/hint），页面据此分行展示，
//      绝不把失败压成一句"失败"。私钥/PSK 从不进入本文件之外的任何状态。

import { apiBaseFrom } from "./base";

export type AuthState = {
  needs_setup: boolean;
  // default_password：仍在使用默认口令 111，界面必须常驻警示。
  default_password: boolean;
  min_password_len: number;
  version: string;
  dry_run: boolean;
};

export type Me = {
  readonly: boolean;
  csrf: string;
  version: string;
  dry_run: boolean;
  expires?: string;
};

export type Check = {
  id: string;
  title: string;
  status: "ok" | "warn" | "fail" | "skip";
  detail: string;
  hint?: string;
};

export type DoctorReport = {
  checks: Check[];
  overall: string;
  generated_at: string;
  simulated: boolean;
};

export type Profile = {
  id: string;
  name: string;
  protocol: string;
  role: "server" | "client";
  enabled: boolean;
  iface: string;
  table_id: number;
  mark: number;
  state: string;
  state_reason?: string;
  last_error?: string;
  generation: number;
  created_at?: string;
  updated_at?: string;
  spec?: Record<string, unknown>;
};

export type PlanFile = { path: string; bytes: number; mode: number };

export type Plan = {
  profile_id: string;
  hash: string;
  files: PlanFile[];
  commands: string[][];
  warnings?: string[];
};

export type ProbePeer = { public_key?: string; endpoint?: string; allowed_ips?: string[] };

export type ProbeStatus = {
  iface?: string;
  present: boolean;
  unobserved: boolean;
  simulated: boolean;
  collected_at?: string;
  peers?: ProbePeer[] | null;
};

export type ProfileStatus = { profile_id: string; state: string; probe: ProbeStatus };

export type Peer = {
  id: string;
  name: string;
  kind: string;
  public_key: string;
  tunnel_ip: string;
  enabled: boolean;
  revoked: boolean;
  created_at?: string;
  // allowed_cidrs 是**站点**对端宣告的远端网段（P2 站点到站点）。
  // 它是公网/私网网段清单，不是密钥材料，可以回显；空的站点对端只建隧道地址、不铺主表路由。
  allowed_cidrs?: string[];
};

// NewPeer 只在创建成功后出现一次：config_text / qr_png 里就是客户端凭据，
// 刷新页面即不可再取（P1 不持久化客户端私钥，/bundle 回 501）。
export type NewPeer = {
  id: string;
  name: string;
  kind: string;
  tunnel_ip: string;
  public_key?: string;
  preshared?: boolean;
  endpoint: string;
  config_text: string;
  qr_png: string;
  // OpenVPN：证书序列号与"没有二维码时的原因"。
  cert_serial?: string;
  qr_note?: string;
};

export type Issue = {
  field?: string;
  code: string;
  severity: "error" | "warning";
  message: string;
  hint?: string;
};

// ApiError 保留后端信封的三段：code（稳定契约，前端按它分支）、message（人话）、
// hint（下一步做什么）。status=0 表示请求根本没发出去（网络错误）。
export class ApiError extends Error {
  status: number;
  code: string;
  hint: string;
  issues: Issue[];

  constructor(status: number, code: string, message: string, hint = "", issues: Issue[] = []) {
    super(message);
    this.status = status;
    this.code = code;
    this.hint = hint;
    this.issues = issues;
  }
}

// toApiError 把任意抛出物收敛成 ApiError（页面只需要处理一种形状）。
export function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e;
  if (e instanceof Error) return new ApiError(0, "CLIENT_ERROR", e.message);
  return new ApiError(0, "CLIENT_ERROR", String(e));
}

// 会话令牌的本地副本：以 Authorization: Bearer 发送，不依赖 Cookie。
// 为什么不用 localStorage：管理面令牌不该在关掉标签页后还留着。
const TOKEN_KEY = "fnosvpn.session";

// memToken 是**内存里的权威副本**：sessionStorage 在 iframe/隐私模式/分区存储下
// 可能抛异常或被清理。若只依赖它，登录成功后第一次请求就可能没有 Authorization 头，
// 表现为"登录成功、下一跳 401"——这正是真机上出现过的那一类故障。
let memToken = "";

function getToken(): string {
  if (memToken) return memToken;
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setToken(t: string) {
  memToken = t;
  try {
    if (t) sessionStorage.setItem(TOKEN_KEY, t);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // 存不进去也无妨：内存副本仍然有效，刷新页面前一切正常。
  }
}

let csrf = "";
let onUnauthorized: (() => void) | null = null;

export function setCSRF(v: string) {
  csrf = v || "";
}

export function getCSRF(): string {
  return csrf;
}

// setUnauthorizedHandler 注册"401 了怎么办"：由 App 负责把界面切回登录。
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

type ErrorEnvelope = {
  error?: { code?: string; message?: string; hint?: string; trace_id?: string };
  issues?: Issue[];
};

// apiBaseFrom 从当前页面路径推断"应用挂载点"（实现在 base.ts，便于 Node 侧回归）。
//
// 为什么不能直接用 `new URL(".", href)`：那只在路径以 `/` 结尾（真·目录）时才对。
// fnOS 网关把应用挂在 `/app/fnosvpn`（**没有尾斜杠**）时，new URL(".", …) 得到 `/app`
// —— 于是前端把请求发到 `/app/api/v1/…`，网关不认识这个前缀，直接 404 not_found。
// 症状特别容易被误读：登录页照常显示（探测失败被当成"未登录"），一提交就 404。
//
// 规则：把当前路径当成"应用目录"本身，除非它明显是一个文件（末段带扩展名）。
export const API_BASE = apiBaseFrom(window.location.pathname);
// API_FALLBACK 是"父目录"形态（/app/fnosvpn → /app）：仅在首次请求 404 时重试一次。
// 覆盖反向代理把 index 服在 `/app/fnosvpn/` 而把 API 挂在 `/app/` 的少数部署。
const API_FALLBACK = (() => {
  const p = window.location.pathname.replace(/\/+$/, "");
  const i = p.lastIndexOf("/");
  return i <= 0 ? "" : p.slice(0, i);
})();

async function req<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body !== undefined) headers.set("Content-Type", "application/json");
  if (csrf && method !== "GET" && method !== "HEAD") headers.set("X-CSRF-Token", csrf);
  const tok = getToken();
  if (tok) headers.set("Authorization", "Bearer " + tok);

  let res: Response;
  try {
    const url = path.startsWith("/") ? API_BASE + path : path;
    res = await fetch(url, { ...init, method, headers, credentials: "same-origin" });
    // 404 且基址还有"父目录"可选 ⇒ 换一个基址重试一次。
    // 为什么安全：404 表示请求**没有被路由到任何处理器**，服务端没有产生副作用；
    // 真正处理过的请求不会以 404 结束，因此重试不会造成重复提交。
    if (res.status === 404 && API_FALLBACK !== API_BASE && path.startsWith("/")) {
      res = await fetch(API_FALLBACK + path, { ...init, method, headers, credentials: "same-origin" });
    }
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", "无法连接管理服务", "确认 fnosvpn serve 仍在运行，且页面与其同源");
  }

  if (res.status === 401) {
    setToken("");
    onUnauthorized?.();
    throw new ApiError(401, "AUTH_REQUIRED", "会话已失效，请重新登录");
  }
  if (res.status === 204) return undefined as T;

  const text = await res.text();
  let body: unknown = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  if (!res.ok) {
    const env = (body ?? {}) as ErrorEnvelope;
    const issues = env.issues ?? [];
    // 422 的 issue 列表是"填到一半的表单"契约：没有 error 信封，只有 issues。
    if (!env.error && issues.length > 0) {
      const first = issues.find((i) => i.severity === "error") ?? issues[0];
      throw new ApiError(res.status, first.code || "VALIDATION_FAILED", first.message, first.hint ?? "", issues);
    }
    throw new ApiError(
      res.status,
      env.error?.code || `HTTP_${res.status}`,
      env.error?.message || res.statusText || "请求失败",
      env.error?.hint ?? "",
      issues,
    );
  }
  return body as T;
}

// changePassword 修改管理员口令：必须先验证当前口令（服务端用登录路径校验）。
export function changePassword(current: string, next: string): Promise<{ ok: boolean }> {
  return req<{ ok: boolean }>("/api/v1/auth/password", {
    method: "POST",
    body: JSON.stringify({ current, new: next }),
  });
}

// authState 决定进站第一屏：需要设置口令 → 引导页，否则 → 登录页。
export function authState(): Promise<AuthState> {
  return req<AuthState>("/api/v1/auth/state");
}

// setup 只在"尚未设置口令"时可用（服务端会 409 ALREADY_SETUP）。
// 成功后直接拿到会话，不需要再登录一次。
export async function setup(password: string, confirm?: string): Promise<Me> {
  const body = await req<Me & { token?: string }>("/api/v1/auth/setup", {
    method: "POST",
    body: JSON.stringify({ password, confirm }),
  });
  if (body.token) setToken(body.token);
  setCSRF(body.csrf);
  return body;
}

export async function login(password: string): Promise<Me> {
  // 注意：req 的返回类型是 Me，但登录响应还额外带 token —— 这里先按 unknown 取。
  const body = await req<Me & { token?: string }>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
  if (body.token) setToken(body.token);
  setCSRF(body.csrf);
  return body;
}

export async function logout(): Promise<void> {
  try {
    await req<void>("/api/v1/auth/logout", { method: "POST" });
  } finally {
    setToken("");
    setCSRF("");
  }
}

export async function me(): Promise<Me> {
  const body = await req<Me>("/api/v1/auth/me");
  setCSRF(body.csrf);
  return body;
}

export async function doctor(): Promise<DoctorReport> {
  return req<DoctorReport>("/api/v1/system/doctor");
}

export async function listProfiles(): Promise<Profile[]> {
  const body = await req<{ profiles: Profile[] }>("/api/v1/profiles");
  return body.profiles ?? [];
}

export async function getProfile(id: string): Promise<Profile> {
  return req<Profile>(`/api/v1/profiles/${encodeURIComponent(id)}`);
}

export type CreateProfileReq = {
  name: string;
  protocol: string;
  role: string;
  spec: Record<string, unknown>;
};

export type CreateProfileResp = {
  id?: string;
  name?: string;
  iface?: string;
  table_id?: number;
  mark?: number;
  state?: string;
  plan?: { hash: string };
  issues?: Issue[];
};

export async function createProfile(body: CreateProfileReq): Promise<CreateProfileResp> {
  return req<CreateProfileResp>("/api/v1/profiles", { method: "POST", body: JSON.stringify(body) });
}

// validateProfile 是"预检"：失败也回 200 + issue 列表，因此不用错误信封。
export async function validateProfile(body: CreateProfileReq): Promise<Issue[]> {
  const res = await req<{ issues: Issue[] }>("/api/v1/profiles/validate", {
    method: "POST",
    body: JSON.stringify(body),
  });
  return res.issues ?? [];
}

export async function planProfile(id: string): Promise<Plan> {
  return req<Plan>(`/api/v1/profiles/${encodeURIComponent(id)}/plan`, { method: "POST" });
}

// ProfileTransition 是 apply / enable / rollback 的共同回执。
//
// history_persisted 说明**站点网段历史**（下一代撤销陈旧主表路由的唯一依据）有没有
// 写回库：HTTP 仍是 200（配置已经生效），但没记住是另一件事，必须能判别，
// 否则陈旧路由会永远没人撤（黑洞），而用户以为一切正常。
export type ProfileTransition = {
  hash: string;
  generation?: number;
  state?: string;
  history_persisted?: boolean;
  history_error?: string;
};

export async function applyProfile(id: string, planHash: string): Promise<ProfileTransition> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/apply`, {
    method: "POST",
    body: JSON.stringify({ plan_hash: planHash }),
  });
}

export async function enableProfile(id: string): Promise<ProfileTransition> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/enable`, { method: "POST" });
}

export async function disableProfile(id: string): Promise<{ state: string }> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/disable`, { method: "POST" });
}

// deleteProfile 删除实例：后端会先停接口、再删库、再清理孤儿快照（204 无正文）。
// 编号不回收 —— 调用方要把这一点写进提示，否则用户会以为"删了就能复用编号"。
export async function deleteProfile(id: string): Promise<void> {
  await req<void>(`/api/v1/profiles/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function rollbackProfile(id: string): Promise<ProfileTransition> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/rollback`, { method: "POST" });
}

// updateProfileSpec 只改规格（PATCH /profiles/{id}）。
//
// 私钥刻意**不在**本文件的任何类型里：后端在 spec 缺 private_key 时沿用原私钥，
// 因此前端只需要把非敏感字段原样回传，永远不需要（也拿不到）私钥。
export async function updateProfileSpec(id: string, spec: Record<string, unknown>): Promise<{ id: string; state: string; plan?: { hash: string } }> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify({ spec }),
  });
}

export async function status(id: string): Promise<ProfileStatus> {
  return req<ProfileStatus>(`/api/v1/profiles/${encodeURIComponent(id)}/status`);
}

export async function listPeers(id: string): Promise<Peer[]> {
  const body = await req<{ peers: Peer[] }>(`/api/v1/profiles/${encodeURIComponent(id)}/peers`);
  return body.peers ?? [];
}

// NewPeerReq 是新增对端的请求体。
//
// kind=device 是默认值；kind=site 时 allowed_cidrs 才是"远端 LAN 网段"，
// 服务端会把每个非 /32 前缀铺成主表路由（`ip route replace <cidr> dev fnv-*`）。
// 站点网段只能从这里进库：空 = 只建隧道地址，不铺主表路由。
export type NewPeerReq = {
  name: string;
  kind?: string;
  endpoint?: string;
  allowed_cidrs?: string[];
};

// downloadPeerOvpn 取回某个 OpenVPN 对端的 .ovpn 文本（可反复导出）。
//
// 走 fetch 而不是 <a href>：会话可能以 Bearer 头携带，普通链接带不上。
// installDeps 在宿主机安装依赖（仅 openvpn / strongswan 白名单；需要 live 模式）。
export function installDeps(packages: string[]): Promise<{ ok: boolean; installed: string[] }> {
  return req<{ ok: boolean; installed: string[] }>("/api/v1/system/deps/install", {
    method: "POST",
    body: JSON.stringify({ packages }),
  });
}

export async function downloadPeerOvpn(profileID: string, peerID: string): Promise<string> {
  const tok = getToken();
  const res = await fetch(
    `${API_BASE}/api/v1/profiles/${encodeURIComponent(profileID)}/peers/${encodeURIComponent(peerID)}/ovpn`,
    { headers: tok ? { Authorization: "Bearer " + tok } : {}, credentials: "same-origin" },
  );
  if (res.status === 401) {
    setToken("");
    onUnauthorized?.();
    throw new ApiError(401, "AUTH_REQUIRED", "会话已失效，请重新登录");
  }
  if (!res.ok) throw new ApiError(res.status, "EXPORT_FAILED", "导出 .ovpn 失败", "确认该对端仍存在");
  return res.text();
}

export async function createPeer(id: string, body: NewPeerReq): Promise<NewPeer> {
  const payload: Record<string, unknown> = { name: body.name };
  if (body.kind) payload.kind = body.kind;
  if (body.endpoint && body.endpoint.trim() !== "") payload.endpoint = body.endpoint.trim();
  if (body.allowed_cidrs && body.allowed_cidrs.length > 0) payload.allowed_cidrs = body.allowed_cidrs;
  return req<NewPeer>(`/api/v1/profiles/${encodeURIComponent(id)}/peers`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deletePeer(id: string, peerID: string): Promise<void> {
  await req<void>(`/api/v1/profiles/${encodeURIComponent(id)}/peers/${encodeURIComponent(peerID)}`, {
    method: "DELETE",
  });
}

// ---------------------------------------------------------------------------
// 策略路由（P2）。契约见 .superpowers/sdd/2026-12-07-.../task-15to16-report.md
// 的「给 T17 的接口契约」——那里的状态码与 code 是稳定契约，页面按它分支。
//
// 一条贯穿本段的纪律：**改库 ≠ 生效**。POST/PATCH 只改库并回一个 plan_hash
// （pending:true），真正装载规则集是 applyRouting(plan_hash)。
// 用户看到的哈希与执行的哈希必须是同一份（否则就是"看到 A 执行 B"）。
// ---------------------------------------------------------------------------

export type PortRange = { proto: string; from: number; to: number };

export type Classifier = {
  src_cidrs?: string[];
  dst_cidrs?: string[];
  ports?: PortRange[];
  cgroups?: string[];
  fallback?: boolean;
};

export type EgressHop = { priority: number; profile_id?: string };

export type PolicyHealth = {
  method: string;
  targets: string[];
  port?: number;
  interval_ms: number;
  timeout_ms: number;
  fail_threshold: number;
  recover_threshold: number;
  hold_down_s: number;
};

export type Policy = {
  id: string;
  name: string;
  enabled: boolean;
  sort_order: number;
  match: Classifier;
  egress: EgressHop[];
  health: PolicyHealth;
  switchback: string;
  on_all_down: string;
};

// PolicyReq 是保存请求体（Policy 的任意子集；后端补默认值）。
export type PolicyReq = {
  name?: string;
  enabled?: boolean;
  sort_order?: number;
  match?: Classifier;
  egress?: EgressHop[];
  health?: PolicyHealth;
  switchback?: string;
  on_all_down?: string;
};

export type PreviewTunnel = {
  profile_id: string;
  iface: string;
  idx: number;
  mark: string;
  table: number;
  masquerade: boolean;
};

// PreviewSummary 是"这次会动什么"的摘要。
// rules_out 与 rules_pre 必须分开看：按进程（cgroup）分流的策略只进 output 链。
export type PreviewSummary = {
  rules: number;
  rules_out: number;
  rules_pre: number;
  sets: number;
  tunnels: PreviewTunnel[];
  policy_id: string;
  in_ruleset: boolean;
  rule_comment: string;
  mark_out: number;
  ip_ops: number;
};

export type PolicyPreview = Policy & {
  plan_hash?: string;
  pending?: boolean;
  summary?: PreviewSummary;
  nft?: string[];
  nft_bytes?: number;
  nft_total_lines?: number;
  ops?: string[];
  warnings?: Issue[];
  issues?: Issue[];
};

export type PolicyList = {
  policies: Policy[];
  plan_hash?: string;
  pending?: boolean;
  // 算不出计划时列表仍然有效（issues 只是"暂时预览不了"的说明）。
  issues?: Issue[];
};

export type RoutingRule = {
  prio: number;
  table: number;
  from_all: boolean;
  mark: string;
  has_mark: boolean;
  to: string;
  has_to: boolean;
};

export type RoutingRoute = { table: number; dst: string; dev: string };

export type RoutingCounter = {
  comment: string;
  packets: number;
  bytes: number;
  present: boolean;
  handle: number;
  chain: string;
};

// RouteCheck 是"自带标记的探测真的走了预期隧道"的内核判据。
// observed=false 表示**没测成**（DryRun 未注入 / 命令不可用）：既不是通过也不是失败。
export type RouteCheck = {
  probe: string;
  mark: string;
  iface: string;
  table: number;
  observed: boolean;
  ok: boolean;
  vacuous: boolean;
  checked: number;
  total: number;
  sampled: number;
  raw: string;
};

export type TunnelState = {
  profile_id: string;
  iface: string;
  idx: number;
  mark: string;
  table: number;
  prio: number;
  // policy.Health 没有 json tag，序列化出来是 PascalCase（State/ConsecFail/…）。
  // 刻意按真实形状声明：把它写成 snake_case 会让 UI 永远读到 undefined。
  health?: Record<string, unknown>;
  active: boolean;
};

export type RoutingPolicyState = {
  id: string;
  name: string;
  enabled: boolean;
  active_hop: string;
  hops: EgressHop[];
  switchback: string;
};

export type RoutingState = {
  observed: boolean;
  rules_observed: boolean;
  counters_observed: boolean;
  main_routes_observed: boolean;
  risks_observed: boolean;
  risks: string[];
  problems: string[];
  generation: number;
  reloads: number;
  last_hash: string;
  last_loaded_at?: string;
  mark: number;
  guard: { prefixes: string[]; port: number; local_cidrs: string[] };
  // hop_kinds 必须用来区分"阻断"与"直连"：两者 active_hop 都是 ""。
  hop_kinds: Record<string, string>;
  tunnels: TunnelState[];
  policies: RoutingPolicyState[];
  rules: RoutingRule[];
  routes: RoutingRoute[];
  counters: RoutingCounter[];
  iface: Record<string, { rx_bytes: number; tx_bytes: number; observed: boolean }>;
  checks: RouteCheck[];
};

export type RoutingApplyResult = {
  plan_hash: string;
  generation: number;
  loaded: boolean;
  skipped?: boolean;
  ops: number;
  rolled_back?: boolean;
  risks?: string[];
  checks?: RouteCheck[];
  warnings?: Issue[];
  notes?: string[];
};

export type RouteVerify = {
  profile_id: string;
  ok: boolean;
  observed: boolean;
  iface: string;
  mark: string;
  probe: string;
  actual_iface: string;
  table: number;
  raw: string;
  argv: string;
};

export type EventView = {
  id: number;
  at: string;
  kind: string;
  severity: string;
  profile_id?: string;
  policy_id?: string;
  message: string;
  detail?: string;
};

export async function listPolicies(): Promise<PolicyList> {
  const body = await req<PolicyList>("/api/v1/policies");
  return { ...body, policies: body.policies ?? [], issues: body.issues ?? [] };
}

export async function createPolicy(body: PolicyReq): Promise<PolicyPreview> {
  return req<PolicyPreview>("/api/v1/policies", { method: "POST", body: JSON.stringify(body) });
}

export async function updatePolicy(id: string, body: PolicyReq): Promise<PolicyPreview> {
  return req<PolicyPreview>(`/api/v1/policies/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
}

// deletePolicy 只删库：内核里的规则仍在，直到下一次 applyRouting。
// 新的 plan_hash 在响应头 X-Plan-Hash；这里刻意不读头（204 无正文），
// 调用方刷新列表即可拿到同一份哈希 —— 少一条解析路径就少一处偏差。
export async function deletePolicy(id: string): Promise<void> {
  await req<void>(`/api/v1/policies/${encodeURIComponent(id)}`, { method: "DELETE" });
}

// previewPolicy 预览一条策略（可带未保存的改动）。
// 空 body = 预览库里那一条；给了字段就按部分更新合并后再编译。
export async function previewPolicy(id: string, body?: PolicyReq): Promise<PolicyPreview> {
  return req<PolicyPreview>(`/api/v1/policies/${encodeURIComponent(id)}/preview`, {
    method: "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

// previewNewPolicy 预览"这条还没保存的策略存进去之后，规则集会变成什么样"。
// 与预览/保存走同一条校验路径（命中管理面、站点冲突都会在这里被拒），
// 所以不会出现"预览能过、保存被拒"的不一致。
export async function previewNewPolicy(body: PolicyReq): Promise<PolicyPreview> {
  return req<PolicyPreview>("/api/v1/policies/preview", { method: "POST", body: JSON.stringify(body) });
}

// normalizeState 把 Go 的 nil slice（序列化成 null）归一成空数组/空对象。
//
// 为什么在客户端做：`risks: null` 与 `risks: []` 在语义上是同一件事（没有风险条目），
// 但 `null.length` 会直接抛异常把整页打白 —— 而"状态页打白"恰好发生在最需要它的排障时刻。
// 归一一次，比在每个页面写 `?? []` 可靠（漏一处就是一次白屏）。
function normalizeState(st: RoutingState): RoutingState {
  return {
    ...st,
    risks: st.risks ?? [],
    problems: st.problems ?? [],
    hop_kinds: st.hop_kinds ?? {},
    tunnels: st.tunnels ?? [],
    policies: st.policies ?? [],
    rules: st.rules ?? [],
    routes: st.routes ?? [],
    counters: st.counters ?? [],
    iface: st.iface ?? {},
    checks: st.checks ?? [],
    guard: st.guard ?? { prefixes: [], port: 0, local_cidrs: [] },
  };
}

// RoutingPreview 是**全局**预览（POST /routing/preview，无请求体）的响应。
//
// 为什么需要它：apply 之前必须有一份可用的 plan_hash，而策略页在没有打开编辑器
// （没有 policy id、没有 form）时，此前只能靠列表顶层的 plan_hash —— 那是只读的，
// 刷新不了。于是 `409 PLAN_STALE` 之后页面没有任何合法手段重新取哈希（死路）。
// 这条端点就是"无 form 也能重新预览"的入口：不落盘、不装载、只需会话。
export type RoutingPreview = {
  hash: string;
  rule_count: number;
  tunnels: PreviewTunnel[];
  ops: string[];
  warnings: Issue[];
};

export async function previewRouting(): Promise<RoutingPreview> {
  const body = await req<RoutingPreview>("/api/v1/routing/preview", { method: "POST" });
  // Go 的 nil slice 会序列化成 null：预览卡会直接 for-of，这里归一一次（与 routingState 同理）。
  return { ...body, tunnels: body.tunnels ?? [], ops: body.ops ?? [], warnings: body.warnings ?? [] };
}

export async function routingState(): Promise<RoutingState> {
  return normalizeState(await req<RoutingState>("/api/v1/routing/state"));
}

export async function applyRouting(planHash: string): Promise<RoutingApplyResult> {
  return req<RoutingApplyResult>("/api/v1/routing/apply", {
    method: "POST",
    body: JSON.stringify({ plan_hash: planHash }),
  });
}

export async function rollbackRouting(): Promise<RoutingApplyResult> {
  return req<RoutingApplyResult>("/api/v1/routing/rollback", { method: "POST" });
}

export async function routeVerify(id: string): Promise<RouteVerify> {
  return req<RouteVerify>(`/api/v1/profiles/${encodeURIComponent(id)}/route-verify`);
}

export async function listEvents(limit = 50): Promise<EventView[]> {
  const body = await req<{ events: EventView[] }>(`/api/v1/events?limit=${limit}`);
  return body.events ?? [];
}
