// 策略编辑器 / 安全门禁的纯函数回归（无浏览器、无测试框架）。
//
//   node --experimental-strip-types scripts/check-policies.mts   （web/ 下执行）
//
// 为什么这些必须钉住：
//   - moveHop 不重排 priority → 后端 HOPS_PRIORITY_CONFLICT，用户会以为"拖一下就把策略弄坏了"；
//   - validateLocally 漏判管理端口 → 用户白填一次表单（后端仍会 400，所以是体验问题）；
//   - applyBlockReason 判据写错**不是体验问题**：漏判等于 UI 绕过了后端的 fail-closed。
import { moveHop, renumber, toReq, validateLocally, describeMatch, emptyForm } from "../src/pages/policies.logic.ts";
import { applyBlockReason, applyReady, previewedHashAfterPreview, refreshPlanAfterStale, verifyTone } from "../src/gate-logic.ts";

function assert(cond: boolean, msg: string): void {
  if (!cond) {
    console.error("FAIL: " + msg);
    process.exit(1);
  }
}

// ① 拖拽排序：移动候选必须「按下标移动并重排 priority」，否则后端 HOP_PRIORITY_INVALID。
{
  const hops = [
    { priority: 1, profile_id: "a" },
    { priority: 2, profile_id: "b" },
    { priority: 3, profile_id: "c" },
  ];
  const moved = moveHop(hops, 2, 0); // 把第 3 个拖到第 1 位
  assert(moved.map((h) => h.profile_id).join(",") === "c,a,b", "顺序应为 c,a,b，实际 " + moved.map((h) => h.profile_id));
  assert(moved.map((h) => h.priority).join(",") === "1,2,3", "priority 必须连续从 1 开始，实际 " + moved.map((h) => h.priority));
  // 入参不被就地修改（否则 React/Preact 的状态比较会失效）。
  assert(hops[0].profile_id === "a", "moveHop 不能就地修改入参");
  // 越界/原地移动返回原数组（点错方向不产生状态变更）。
  assert(moveHop(hops, 0, 0) === hops, "原地移动应返回原数组");
  assert(moveHop(hops, 5, 0) === hops, "越界移动应返回原数组");
}

// ② 提交前必须拦住"兜底 + 管理端口"这类会把自己锁在门外的策略。
{
  const errs = validateLocally({ ports: [{ proto: "tcp", from: 8099, to: 8099 }], fallback: true, dst: [] });
  assert(errs.length === 1, "应恰好 1 条错误，实际 " + errs.length);
  assert(/管理端口/.test(errs[0]), "错误文案必须提到管理端口，实际：" + errs[0]);

  // 指定了目标网段就不算"命中管理面"（管理面只在目标含本机时才危险）。
  const ok = validateLocally({ ports: [{ proto: "tcp", from: 8099, to: 8099 }], fallback: false, dst: ["192.168.50.0/24"] });
  assert(ok.length === 0, "限定目标网段时不应报管理端口冲突，实际：" + ok.join("；"));

  // 端口段非法也要在本地就说清（起始 > 结束 是最常见的笔误）。
  const bad = validateLocally({ ports: [{ proto: "tcp", from: 900, to: 21 }], fallback: false, dst: [] });
  assert(bad.some((e) => /端口段非法/.test(e)), "起始>结束必须报错，实际：" + bad.join("；"));

  // 网段写法笔误（缺掩码 / 越界八位组）。
  const cidr = validateLocally({ ports: [], fallback: false, dst: ["192.168.50.0"], src: [] });
  assert(cidr.some((e) => /网段写法非法/.test(e)), "缺掩码必须报错，实际：" + cidr.join("；"));
}

// ③ toReq 必须自己重排 priority：即便某条 UI 路径漏了 renumber，发出去的也仍是 1..n。
{
  const f = { ...emptyForm(), name: "  bt  ", ports: [{ proto: "tcp", from: 51413, to: 51413 }] };
  const req = toReq({ ...f, hops: [{ priority: 7, profile_id: "b" }, { priority: 3 }] });
  assert(req.egress!.map((h) => h.priority).join(",") === "1,2", "toReq 必须重排 priority");
  assert(req.egress![0].profile_id === "b", "toReq 不能改变候选顺序");
  assert(req.name === "bt", "名称要 trim");
  assert(req.on_all_down === "block", "默认 on_all_down 必须是 block（安全默认）");
  // 兜底策略不发条件（后端会忽略它们并给警告，库里不该留一份"看起来带条件"的策略）。
  const fb = toReq({ ...f, fallback: true, dstText: "0.0.0.0/0" });
  assert((fb.match!.dst_cidrs ?? []).length === 0 && fb.match!.fallback === true, "兜底策略不应带目标网段条件");
}

// ④ renumber / describeMatch 两个显示与编号的小工具。
{
  assert(renumber([{ priority: 5 }, { priority: 9 }]).map((h) => h.priority).join(",") === "1,2", "renumber 必须重排");
  assert(/兜底/.test(describeMatch({ fallback: true })), "兜底策略摘要必须写「兜底」");
  assert(/tcp:443/.test(describeMatch({ ports: [{ proto: "tcp", from: 443, to: 443 }] })), "端口摘要格式应为 proto:port");
}

// ⑤ 安全门禁：两条判据必须拦，且**只拦这两条**。
{
  const base = {
    observed: true, rules_observed: true, counters_observed: true, main_routes_observed: true,
    risks_observed: true, risks: [], problems: [], generation: 1, reloads: 1, last_hash: "h",
    mark: 0x5600, guard: { prefixes: [], port: 8099, local_cidrs: [] }, hop_kinds: {},
    tunnels: [], policies: [], rules: [], routes: [], counters: [], iface: {}, checks: [],
  };
  assert(applyBlockReason(null) !== "", "读不到状态时必须禁用应用");
  assert(applyBlockReason({ ...base, observed: false }) !== "", "observed=false 必须禁用应用");
  assert(applyBlockReason({ ...base, risks: ["ip rule 退回文本解析"] }) !== "", "risks 非空必须禁用应用");
  assert(applyBlockReason(base) === "", "状态可信且无 risks 时必须允许应用");
  // 关键边界：risks_observed=false 只表示"还没装载过、因此不知道有没有风险"，
  // 把它也当成禁用条件等于让新机器永远装不上（第一次 apply 就永远点不了）。
  assert(applyBlockReason({ ...base, risks_observed: false }) === "", "risks_observed=false 不得单独禁用应用");
}

// ⑥ route-verify 三态：通过 / 不符 / 没测成，一个都不能混。
{
  const v = { profile_id: "p", ok: true, observed: true, iface: "fnv-wg1", mark: "0x5601", probe: "1.1.1.1", actual_iface: "fnv-wg1", table: 1001, raw: "", argv: "ip -4 route get 1.1.1.1 mark 0x5601" };
  assert(verifyTone(v).tone === "ok", "ok+observed 必须判通过");
  assert(verifyTone({ ...v, ok: false, actual_iface: "fnv-wg2" }).tone === "fail", "ok=false 必须判失败");
  const un = verifyTone({ ...v, ok: false, observed: false });
  assert(un.tone === "warn" && /未观测/.test(un.text), "observed=false 必须是「未观测」而不是失败/通过");
}

// ⑦ 硬约束：策略请求体里**不得**出现任何密钥字段（策略只描述"哪些流量走哪个出口"）。
{
  const body = JSON.stringify(toReq({ ...emptyForm(), name: "x" }));
  for (const needle of ["private_key", "preshared", "psk", "public_key"]) {
    assert(!body.includes(needle), "策略请求体不得包含密钥字段：" + needle);
  }
}

// ⑧ 应用的前置条件（F2）：必须"看过"过当前这一份规则集，而不只是"有哈希"。
{
  const fresh = applyReady({ previewedHash: "", currentHash: "h1" });
  assert(!fresh.ok && /预览/.test(fresh.reason), "初始态（从未预览）必须禁用应用，实际：" + JSON.stringify(fresh));
  const ok = applyReady({ previewedHash: "h1", currentHash: "h1" });
  assert(ok.ok && ok.reason === "", "预览过且哈希一致时必须允许应用，实际：" + JSON.stringify(ok));
  const stale = applyReady({ previewedHash: "h1", currentHash: "h2" });
  assert(!stale.ok && /重新预览/.test(stale.reason), "预览之后库变了必须要求重新预览，实际：" + JSON.stringify(stale));
  const noHash = applyReady({ previewedHash: "h1", currentHash: "" });
  assert(!noHash.ok, "没有待应用哈希时必须禁用应用");
}

// ⑨ PLAN_STALE 的刷新路径（F1）：必须真的重新 preview 一次，且**不**自动重试 apply。
//    这条断言的目的很直接：旧实现在没有 form 时 `doPreview()` 直接返回 null，
//    于是 stale → 什么都没发生 → 用户拿着旧哈希反复点 → 反复 409（死路）。
{
  let calls = 0;
  const got = await refreshPlanAfterStale(async () => {
    calls++;
    return { hash: "newhash-0123456789" };
  });
  assert(calls === 1, "stale 之后必须恰好重新预览一次，实际 " + calls);
  assert(got.hash === "newhash-0123456789", "必须把新哈希交回调用方（下次应用用它）");
  assert(/已刷新预览/.test(got.notice) && got.notice.includes("newhash-0123"), "提示必须说清已刷新并给出新哈希前缀：" + got.notice);

  // 预览本身失败时不能假装刷新成功（调用方要能看到错误）。
  let failed = false;
  try {
    await refreshPlanAfterStale(async () => {
      throw new Error("network down");
    });
  } catch {
    failed = true;
  }
  assert(failed, "预览失败时必须抛给调用方，不能吞成「已刷新」");
}

// ⑩ F4：预览门禁必须认识"未保存编辑"，否则会进 409 死循环。
//
//   dirty + previewed  → 不可应用（预览带的是 override，hash 对不上库里的规则集）；
//   saved + previewed  → 可应用；
//   saved 未预览       → 不可应用（没看过要装的那一份）。
//   previewedHashAfterPreview 是"这次预览能不能当凭据"的唯一判据：dirty 时必须为空。
{
  const dirtyCase = applyReady({ previewedHash: "h1", currentHash: "h1", dirty: true });
  assert(!dirtyCase.ok && /未保存/.test(dirtyCase.reason), "dirty+previewed 必须不可应用，实际：" + JSON.stringify(dirtyCase));
  assert(
    previewedHashAfterPreview({ dirty: true, hash: "h1" }) === "",
    "有未保存编辑时预览不得成为应用凭据（previewedHash 必须为空）",
  );

  const savedPreviewed = applyReady({ previewedHash: "h1", currentHash: "h1", dirty: false });
  assert(savedPreviewed.ok && savedPreviewed.reason === "", "saved+previewed 必须可应用，实际：" + JSON.stringify(savedPreviewed));
  assert(
    previewedHashAfterPreview({ dirty: false, hash: "h1" }) === "h1",
    "无未保存编辑的预览必须成为应用凭据",
  );

  const savedUnpreviewed = applyReady({ previewedHash: "", currentHash: "h1", dirty: false });
  assert(!savedUnpreviewed.ok && /预览/.test(savedUnpreviewed.reason), "saved 未预览必须不可应用，实际：" + JSON.stringify(savedUnpreviewed));

  // 未保存编辑 + 保存后的"新哈希"也不放过：dirty 的优先级高于哈希一致。
  const dirtyStale = applyReady({ previewedHash: "h2", currentHash: "h2", dirty: true });
  assert(!dirtyStale.ok, "dirty 时必须不可应用（哪怕哈希看起来一致）");
}

console.log("check-policies: OK（moveHop/validateLocally/toReq/gate/verify/applyReady/staleRefresh/预览门禁 十组断言全过）");
