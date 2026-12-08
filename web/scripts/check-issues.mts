// 无浏览器下的最小回归（F1）：`POST /profiles/validate` 的正常路径是 200 + issues，
// 这条路径曾经因为"issues 挂在 err 上渲染"而完全不显示。这里直接对纯函数断言，
// 不引入任何测试框架（Node 22.6+ 的 type stripping 即可跑）。
//
//   node --experimental-strip-types scripts/check-issues.mts   （web/ 下执行）
import { issueTone, selectIssues, showErrorBox } from "../src/errors.ts";

function assert(cond: boolean, msg: string): void {
  if (!cond) {
    console.error("FAIL: " + msg);
    process.exit(1);
  }
}

const errIssue = {
  field: "spec.listen_port",
  code: "PORT_INVALID",
  severity: "error" as const,
  message: "监听端口必须在 1-65535",
  hint: "例如 51820",
};
const warnIssue = {
  field: "spec.dns",
  code: "DNS_UNREACHABLE",
  severity: "warning" as const,
  message: "DNS 服务器不可达",
};

// ① 核心回归：没有 error 信封、只有 issues 时必须渲染。
assert(showErrorBox(null, [errIssue]) === true, "200+issues 必须渲染 ErrorBox");
assert(showErrorBox(undefined, [errIssue]) === true, "err 为 undefined 时同样必须渲染");
const picked = selectIssues(null, [errIssue]);
assert(picked.length === 1, "200+issues 必须被 selectIssues 取出");
assert(picked[0].field === "spec.listen_port", "field 必须保留（页面按它定位字段）");
assert(picked[0].hint === "例如 51820", "hint 必须保留（页面给出下一步动作）");

// ② 多条 issues 全要显示（不能只显示第一条）。
assert(selectIssues(null, [errIssue, warnIssue]).length === 2, "多条 issues 必须全部显示");

// ③ severity → 颜色档：error 红、warning 黄。
assert(issueTone(errIssue) === "error", "severity=error → error 档");
assert(issueTone(warnIssue) === "warning", "severity=warning → warning 档");

// ④ 空态不渲染：不要留一块空盒子。
assert(showErrorBox(null, []) === false, "无 err 无 issues 时不应渲染");
assert(showErrorBox(null, null) === false, "issues=null 时不应渲染");
assert(showErrorBox(null, undefined) === false, "issues=undefined 时不应渲染");

// ⑤ 错误信封存在时，显式 issues 优先；没有显式 issues 时退回 err.issues。
const apiErr = { issues: [errIssue] } as never;
assert(selectIssues(apiErr, [warnIssue])[0].code === "DNS_UNREACHABLE", "显式 issues 优先");
assert(selectIssues(apiErr, null).length === 1, "无显式 issues 时退回 err.issues");

console.log("check-issues: OK（200+issues 渲染 / severity 着色 / 空态不渲染 / 信封回退）");
