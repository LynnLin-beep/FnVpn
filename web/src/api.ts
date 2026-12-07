// API 客户端：与 internal/api 的对外契约一一对应。
//
// 三条硬约束体现在这里：
//   1. 写操作一律带 X-CSRF-Token（token 来自登录响应或 /auth/me）；
//   2. 401 一律回到登录页（通过 setUnauthorizedHandler 挂到 App）；
//   3. 错误信封解析成结构化对象（code/message/hint），页面据此分行展示，
//      绝不把失败压成一句"失败"。私钥/PSK 从不进入本文件之外的任何状态。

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
};

// NewPeer 只在创建成功后出现一次：config_text / qr_png 里就是客户端凭据，
// 刷新页面即不可再取（P1 不持久化客户端私钥，/bundle 回 501）。
export type NewPeer = {
  id: string;
  name: string;
  kind: string;
  tunnel_ip: string;
  public_key: string;
  preshared: boolean;
  endpoint: string;
  config_text: string;
  qr_png: string;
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

async function req<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body !== undefined) headers.set("Content-Type", "application/json");
  if (csrf && method !== "GET" && method !== "HEAD") headers.set("X-CSRF-Token", csrf);

  let res: Response;
  try {
    res = await fetch(path, { ...init, method, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", "无法连接管理服务", "确认 fnosvpn serve 仍在运行，且页面与其同源");
  }

  if (res.status === 401) {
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

export async function login(password: string): Promise<Me> {
  const body = await req<Me>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
  setCSRF(body.csrf);
  return body;
}

export async function logout(): Promise<void> {
  await req<void>("/api/v1/auth/logout", { method: "POST" });
  setCSRF("");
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

export async function applyProfile(id: string, planHash: string): Promise<{ hash: string; generation: number; state: string }> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/apply`, {
    method: "POST",
    body: JSON.stringify({ plan_hash: planHash }),
  });
}

export async function enableProfile(id: string): Promise<{ state: string; hash: string; generation: number }> {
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

export async function rollbackProfile(id: string): Promise<{ hash: string }> {
  return req(`/api/v1/profiles/${encodeURIComponent(id)}/rollback`, { method: "POST" });
}

export async function status(id: string): Promise<ProfileStatus> {
  return req<ProfileStatus>(`/api/v1/profiles/${encodeURIComponent(id)}/status`);
}

export async function listPeers(id: string): Promise<Peer[]> {
  const body = await req<{ peers: Peer[] }>(`/api/v1/profiles/${encodeURIComponent(id)}/peers`);
  return body.peers ?? [];
}

export async function createPeer(id: string, name: string, endpoint?: string): Promise<NewPeer> {
  const payload: Record<string, string> = { name };
  if (endpoint && endpoint.trim() !== "") payload.endpoint = endpoint.trim();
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
