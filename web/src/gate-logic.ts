// 规则集安全门禁的**纯函数**（无副作用、无请求、无 JSX）。
//
// 单独成文件（而不是和 useRoutingGate 放一起）是因为它必须在无浏览器环境里
// 用 `node --experimental-strip-types` 直接回归：这里的判据就是"UI 能不能绕过
// 后端的 fail-closed"，写错了没有任何界面能暴露它。
// 只 import type —— 类型在编译期擦除，运行时不会去解析 ../api。

import type { RouteVerify, RoutingState } from "./api";

// applyBlockReason 返回 "" 表示允许应用，否则返回**禁用原因**（直接展示给用户）。
//
// 后端在两种情况下必然拒绝 apply：`state.observed=false`（STATE_UNOBSERVED）
// 与 `state.risks` 非空（RULE_RISKS_PRESENT）。UI 若仍让"应用"可点，用户得到的
// 是一次必然失败的点击，而界面上看不出"这次为什么不该应用"。
//
// 刻意不看 risks_observed：它=false 的语义是"还没装载过，因此不知道有没有风险"，
// 把首次 apply 也锁死等于让新机器永远装不上。真正该拦的是"读不到现状"（observed）
// 与"读到了但知道有缺口"（risks）。
export function applyBlockReason(st: RoutingState | null): string {
  if (!st) return "尚未读取规则集状态：读不到状态时应用会把规则装进未知基线，已禁用";
  if (!st.observed) return "规则集状态不可信（未观测到 nft/ip 现状）：应用会把规则装进未知基线，已禁用";
  if ((st.risks?.length ?? 0) > 0) {
    return `现状快照有 ${st.risks.length} 条已知缺口，应用会被拒绝：${st.risks[0]}`;
  }
  return "";
}

// verifyTone 把 route-verify 的三态翻成 (tone, 文案)。
//
// 三态必须分开：ok=true（通过）、ok=false+observed=true（不符）、observed=false（没测成）。
// 把"没测成"显示成失败会把每次 dry-run 都判红；显示成通过则是谎报。
export function verifyTone(v: RouteVerify): { tone: "ok" | "warn" | "fail"; text: string } {
  if (!v.observed) return { tone: "warn", text: `未观测（没测成，不等于通过）：${v.argv}` };
  if (v.ok) return { tone: "ok", text: `通过：${v.probe} mark ${v.mark} → dev ${v.actual_iface} table ${v.table}` };
  return {
    tone: "fail",
    text: `不通过：期望 dev ${v.iface}，实际 dev ${v.actual_iface || "（无）"} table ${v.table}；${v.argv}`,
  };
}
