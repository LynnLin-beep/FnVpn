import type { ApiError, Issue } from "./api";

// ErrorBox 的显示判据放在这里（而不是内联在 JSX 里），是因为它有一条容易写错的分支：
// `POST /profiles/validate` 的**正常**路径是 `200 + issues[]`（没有 error 信封）——
// 只要把 issues 挂在 err 上渲染，预检就变成"点了没反应"，用户完全看不到填错了什么。

export type IssueTone = "error" | "warning";

// selectIssues 返回实际要渲染的 issue 列表：
//   1. 显式传入的 issues 优先（validate 的 200 响应就靠这条）；
//   2. 否则退回 err 自带的 issues（422/409 等错误信封里也带 issue 列表）；
//   3. 都没有 → 空列表。
// 关键：**与 err 是否为空无关**。err 为 nil 且 issues 非空时必须照常渲染。
export function selectIssues(err: ApiError | null | undefined, explicit?: Issue[] | null): Issue[] {
  if (explicit && explicit.length > 0) return explicit;
  if (!err) return [];
  return err.issues ?? [];
}

// issueTone 把 severity 映射到颜色档：error 红、warning 黄（其余按 error 处理，不静默淡化）。
export function issueTone(issue: Issue): IssueTone {
  return issue.severity === "warning" ? "warning" : "error";
}

// showErrorBox 是"这块要不要渲染"的唯一判据：有错误信封，或有任何 issue。
export function showErrorBox(err: ApiError | null | undefined, explicit?: Issue[] | null): boolean {
  return !!err || selectIssues(err, explicit).length > 0;
}
