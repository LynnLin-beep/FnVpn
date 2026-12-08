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

// applyReady 是「应用规则集」按钮的**唯一**前置判据（审查 F2）。
//
// 为什么要它：列表可以应用、预览却是灰的，等于允许"没看过规则集就装载"。
// 而 apply 的语义是"把这份规则集一次性推进内核" —— 用户必须至少看过一次它长什么样。
// 因此前置条件是"当前待应用的 hash 来自一次**成功的预览**"，不是"hash 非空"：
//   - previewedHash 为空 → 从来没预览过（哪怕列表已经给了 plan_hash）；
//   - previewedHash ≠ currentHash → 预览之后库又变了（保存/删除/别人改过），
//     用户看过的已经不是要装的那一份 → 重新预览；
//   - dirty（有未保存编辑）→ **不可应用**（F4）。预览可以带未保存的 override，
//     那种预览的 hash 永远不会等于库里的 currentHash：用它 apply 只会得到
//     `409 PLAN_STALE` → 自动刷新 → 再 409 的死循环。必须先保存再预览。
// 三条都必须禁用而不是"点了再报错"：报错发生在装载前，但用户已经以为点完就生效了。
export function applyReady(input: { previewedHash: string; currentHash: string; dirty?: boolean }): { ok: boolean; reason: string } {
  if (input.dirty) {
    return { ok: false, reason: "有未保存的编辑：请先保存，再预览并应用（预览包含未保存改动时无法应用）" };
  }
  if (!input.previewedHash) {
    return { ok: false, reason: "请先预览：应用会一次性装载全量规则集，装载前必须先看过它" };
  }
  if (!input.currentHash || input.previewedHash !== input.currentHash) {
    return { ok: false, reason: "规则集已变化（不是你看过的那一份）：请重新预览后再应用" };
  }
  return { ok: true, reason: "" };
}

// previewedHashAfterPreview 是"这次预览能不能充当应用凭据"的**唯一**判据（F4）。
//
// 有未保存编辑时预览仍然可用（用户要看到自己改完的效果），但它带的是**未保存的
// override**：hash 不对应库里的规则集，拿它 apply 必然 `409 PLAN_STALE`。因此
// 这种情况下 previewedHash 必须保持为空 —— "看过"和"看过要装的那一份"不是一回事。
export function previewedHashAfterPreview(input: { dirty: boolean; hash: string }): string {
  return input.dirty ? "" : input.hash;
}

// refreshPlanAfterStale 是 `409 PLAN_STALE` 的**唯一**处置路径（审查 F1）。
//
// 语义：重新取一次预览，把新 hash 交给调用方，并给一句"发生了什么"的提示。
// **不**自动用新 hash 重试 apply —— 那是"看到 A、执行 B"；用户必须再确认一次。
// preview 由调用方注入（有 form 时用带未保存改动的预览，无 form 时用全局预览），
// 因此这条路径不依赖"页面上恰好开着一个编辑器"。preview 抛错时本函数同抛，
// 由调用方渲染 ApiError（不能把"刷新失败"说成"已刷新"）。
export async function refreshPlanAfterStale(
  preview: () => Promise<{ hash: string }>,
): Promise<{ hash: string; notice: string }> {
  const pv = await preview();
  return {
    hash: pv.hash,
    notice: `规则集已变化，已刷新预览（新哈希 ${pv.hash.slice(0, 12)}…）：确认规则集后再点应用。`,
  };
}
