// 策略编辑器的**纯函数**（无 DOM、无请求）：便于在无浏览器环境里回归。
//
// 为什么这些逻辑必须在前端也有一份（后端仍是权威）：
//   1. 候选出口的 priority 必须"唯一且从 1 连续"（后端 HOPS_PRIORITY_CONFLICT）。
//      让用户手填优先级必然填错，所以**重排在移动候选时就做掉**；
//   2. 命中管理端口 8099 的策略后端会 400 POLICY_MANAGEMENT_CONFLICT。
//      等提交才报错太晚：用户在表单里改端口段时就应该看到红字。
// 前端判据与后端**同源**（端口 + 无目标限制），前端漏判不会导致错误应用（后端拦得住），
// 但会让用户白填一次表单。
//
// 硬约束：本文件不出现任何密钥/PSK 字段 —— 策略只描述"哪些流量走哪个出口"。

import type { Classifier, EgressHop, Policy, PolicyReq, PortRange } from "../api";

// MANAGED_PORT 是管理面端口的默认值（后端 guard 会把它一起回显在 routing/state 里，
// 有真实值时优先用真实值；这里只是表单预判用的，不是权威）。
export const MANAGED_PORT = 8099;

// moveHop 把 from 下标的候选移到 to，并把 priority 重排成 1..n。
//
// 后端要求「唯一且从 1 连续」，因此重排在**前端**做，用户永远不需要手填优先级。
// 越界/原地移动返回原数组（不复制），让"点错方向"不会产生一次状态变更。
export function moveHop(hops: EgressHop[], from: number, to: number): EgressHop[] {
  if (from === to || from < 0 || to < 0 || from >= hops.length || to >= hops.length) return hops;
  const out = hops.slice();
  const [moved] = out.splice(from, 1);
  out.splice(to, 0, moved);
  return renumber(out);
}

// renumber 把 priority 写成 1..n（保序）。
// 单独导出：新增/删除候选后也要重排，避免"删掉第 1 个"留下 2,3 这种非法序列。
export function renumber(hops: EgressHop[]): EgressHop[] {
  return hops.map((h, i) => ({ ...h, priority: i + 1 }));
}

// validateLocally 复刻后端的「显式命中管理面」判据（端口 + 无目标限制），
// 让用户在提交前就看到错误；后端仍是权威（这里漏判不会导致错误应用）。
export function validateLocally(c: { ports: PortRange[]; fallback: boolean; dst: string[]; src?: string[] }, mgmtPort = MANAGED_PORT): string[] {
  const errs: string[] = [];
  const hitsMgmt = c.ports.some((p) => p.from <= mgmtPort && mgmtPort <= p.to);
  if (hitsMgmt && (c.fallback || c.dst.length === 0)) {
    errs.push(`端口段包含管理端口 ${mgmtPort} 且未限制目标网段：这条策略会把管理面自己送进隧道（后端会拒绝保存）`);
  }
  for (const p of c.ports) {
    if (!Number.isInteger(p.from) || !Number.isInteger(p.to) || p.from <= 0 || p.from > p.to || p.to > 65535) {
      errs.push(`端口段非法（${p.from}-${p.to}）：起始 ≥1、结束 ≤65535 且起始 ≤结束`);
    }
  }
  for (const raw of [...(c.src ?? []), ...c.dst]) {
    if (parsePrefix(raw) === null) errs.push(`网段写法非法：${raw}（应为 CIDR，如 192.168.50.0/24）`);
  }
  return errs;
}

// parsePrefix 是**形状**检查（不代替后端解析）：非空、含 /、主机位合法。
// 只挡明显的笔误（缺掩码、写成 IPv6 带 -4 的地址段），不做完整 CIDR 归并。
export function parsePrefix(raw: string): string | null {
  const s = raw.trim();
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(s);
  if (!m) return null;
  const octets = m[1].split(".").map((x) => Number(x));
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
  const bits = Number(m[2]);
  if (bits < 0 || bits > 32) return null;
  // 主机位非零（192.168.1.5/24）在语义上是"某个地址"，掩码后才是网段；
  // 后端会 Masked() 归一，但前端提示一句更省事：这里只当作合法（不误报）。
  return s;
}

// splitList 把多行/逗号/空白分隔的文本切成去空字符串列表（保留原始顺序）。
export function splitList(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");
}

// describeMatch 是列表里的「归类条件摘要」：一眼看出这条策略管哪些流量。
export function describeMatch(m: Classifier): string {
  if (m.fallback) return "兜底：未命中任何其它策略的流量";
  const parts: string[] = [];
  const src = m.src_cidrs ?? [];
  const dst = m.dst_cidrs ?? [];
  const ports = m.ports ?? [];
  const cgroups = m.cgroups ?? [];
  if (src.length > 0) parts.push(`源 ${src.join("、")}`);
  if (dst.length > 0) parts.push(`目标 ${dst.join("、")}`);
  if (ports.length > 0) parts.push(ports.map((p) => `${p.proto}:${p.from === p.to ? p.from : `${p.from}-${p.to}`}`).join("、"));
  if (cgroups.length > 0) parts.push(`cgroup ${cgroups.length} 个（仅本机进程）`);
  return parts.length === 0 ? "无条件（全部流量）" : parts.join("；");
}

// describeHops 是「候选隧道顺序」：profile 名 + 直连标记，按 priority 升序。
// nameOf 由调用方注入（页面拿 instances 列表做 id → 名字映射）。
export function describeHops(hops: EgressHop[], nameOf: (id: string) => string): string {
  const sorted = hops.slice().sort((a, b) => a.priority - b.priority);
  return sorted
    .map((h, i) => `${i + 1}. ${h.profile_id ? nameOf(h.profile_id) : "直连"}`)
    .join(" → ");
}

// hopLabel 是单个候选的显示名（编辑器与列表共用）。
export function hopLabel(h: EgressHop, nameOf: (id: string) => string): string {
  return h.profile_id ? nameOf(h.profile_id) : "直连（不打标，走系统默认路由）";
}

// PolicyForm 是编辑器的表单态（全部是**字符串/布尔**，避免 input 的数字转换散落在 JSX 里）。
export type PolicyForm = {
  id: string; // "" = 新建
  name: string;
  enabled: boolean;
  srcText: string;
  dstText: string;
  ports: PortRange[];
  cgroupText: string;
  fallback: boolean;
  hops: EgressHop[];
  method: string;
  targetsText: string;
  intervalMS: number;
  timeoutMS: number;
  failThreshold: number;
  recoverThreshold: number;
  holdDownS: number;
  switchback: string;
  onAllDown: string;
};

// emptyForm 是"新建策略"的初始值：与后端默认值一致（启用 / 自动回切 / 全断阻断）。
//
// on_all_down 默认 block 是安全默认：全候选不可用时宁可丢包，也不静默回落明文出口
// （对隐私类流量，"断网"可见可恢复，"悄悄走直连"是不可见的隐私事故）。
export function emptyForm(): PolicyForm {
  return {
    id: "",
    name: "",
    enabled: true,
    srcText: "",
    dstText: "",
    ports: [],
    cgroupText: "",
    fallback: false,
    hops: [{ priority: 1 }],
    method: "icmp",
    targetsText: "1.1.1.1 223.5.5.5",
    intervalMS: 1000,
    timeoutMS: 700,
    failThreshold: 3,
    recoverThreshold: 2,
    holdDownS: 30,
    switchback: "auto",
    onAllDown: "block",
  };
}

// formFromPolicy 把库里的策略转成表单态（不丢任何维度）。
export function formFromPolicy(p: Policy): PolicyForm {
  return {
    id: p.id,
    name: p.name,
    enabled: p.enabled,
    srcText: (p.match.src_cidrs ?? []).join("\n"),
    dstText: (p.match.dst_cidrs ?? []).join("\n"),
    ports: (p.match.ports ?? []).map((x) => ({ ...x })),
    cgroupText: (p.match.cgroups ?? []).join("\n"),
    fallback: !!p.match.fallback,
    hops: renumber((p.egress ?? []).slice().sort((a, b) => a.priority - b.priority)),
    method: p.health.method || "icmp",
    targetsText: (p.health.targets ?? []).join(" "),
    intervalMS: p.health.interval_ms,
    timeoutMS: p.health.timeout_ms,
    failThreshold: p.health.fail_threshold,
    recoverThreshold: p.health.recover_threshold,
    holdDownS: p.health.hold_down_s,
    switchback: p.switchback || "auto",
    onAllDown: p.on_all_down || "block",
  };
}

// toReq 把表单态翻成请求体：**只发策略本身**，不发 id/plan_hash 这类服务端字段。
//
// 候选在这里重排一次（renumber）：即便某个 UI 路径漏了 renumber，提交出去的
// priority 也仍然是 1..n —— 这是后端唯一接受的形态。
export function toReq(f: PolicyForm): PolicyReq {
  const src = splitList(f.srcText);
  const dst = splitList(f.dstText);
  const cgroups = splitList(f.cgroupText);
  const targets = splitList(f.targetsText);
  const match: Classifier = {
    // 兜底策略的条件会被编译层忽略（后端给 FALLBACK_NOT_EXCLUSIVE 警告）；
    // 前端直接不发条件，免得库里留下一份"看起来带条件、实际不生效"的策略。
    src_cidrs: f.fallback ? [] : src,
    dst_cidrs: f.fallback ? [] : dst,
    ports: f.fallback ? [] : f.ports,
    cgroups: f.fallback ? [] : cgroups,
    fallback: f.fallback,
  };
  return {
    name: f.name.trim(),
    enabled: f.enabled,
    match,
    egress: renumber(f.hops),
    health: {
      method: f.method,
      targets,
      interval_ms: Number(f.intervalMS),
      timeout_ms: Number(f.timeoutMS),
      fail_threshold: Number(f.failThreshold),
      recover_threshold: Number(f.recoverThreshold),
      hold_down_s: Number(f.holdDownS),
    },
    switchback: f.switchback,
    on_all_down: f.onAllDown,
  };
}

// ON_ALL_DOWN 的两个选项（radio，单选）。文案与后端语义逐字对应：
//   block  = 不产生可用 mark（编译期移除该策略的 mark 规则并改写保留 mark）→ 流量被丢弃；
//   direct = 不标记，走系统默认路由（= 明文出口，必须让用户明知）。
export const ON_ALL_DOWN_OPTIONS: { value: string; label: string; help: string }[] = [
  {
    value: "block",
    label: "阻断（推荐）",
    help: "所有候选隧道都不可用时丢弃这些流量：会断网，但不会悄悄回到明文出口。",
  },
  {
    value: "direct",
    label: "直连（回落系统默认路由）",
    help: "所有候选都不可用时改走本机默认路由 —— 等于把这些流量放回明文出口，出口 IP 会暴露。",
  },
];

// SWITCHBACK_OPTIONS 是回切三选一（auto/manual/never）与其代价。
export const SWITCHBACK_OPTIONS: { value: string; label: string; help: string }[] = [
  { value: "auto", label: "自动回切", help: "首选恢复并持续 recover_threshold 次探测成功、再等 hold_down_s 后切回。" },
  { value: "manual", label: "手动回切", help: "首选恢复也不自动切回，需人工把首选拖到第 1 位并重新应用。" },
  { value: "never", label: "从不回切", help: "一旦切到备用就留在备用（适合备用更便宜/更稳的场景）。" },
];
