import type { ComponentChildren } from "preact";
import { ApiError, type Issue } from "./api";
import { issueTone, selectIssues, showErrorBox } from "./errors";
import { useSession } from "./session";

// 状态徽标：ok/warn/fail 之外的状态一律按中性渲染，不编造颜色含义。
export function Badge({ status, children, title }: { status?: string; children?: ComponentChildren; title?: string }) {
  const cls =
    status === "ok" || status === "up"
      ? "ok"
      : status === "warn" || status === "degraded"
        ? "warn"
        : status === "fail" || status === "failed"
          ? "fail"
          : "";
  return (
    <span class={`badge ${cls}`} title={title}>
      {children ?? status}
    </span>
  );
}

// ErrorBox 同时承担两种形状，缺一不可：
//   - 错误信封（4xx/5xx）：code（小号等宽）/ message / hint 三行；
//   - issue 列表（validate 的 200、422 的字段校验）：**与 err 无关地渲染**，
//     每条给出 field / code / message / hint，并按 severity 着色（error 红、warning 黄）。
// 只显示"失败"会让用户没法判断下一步做什么——code 是稳定契约，hint 是动作。
export function ErrorBox({ err, issues }: { err?: ApiError | null; issues?: Issue[] | null }) {
  if (!showErrorBox(err, issues)) return null;
  const list = selectIssues(err, issues);
  return (
    <div class={`errorbox${err ? "" : " plain"}`}>
      {err && (
        <>
          <div class="err-code mono" title="错误码（稳定契约，可据此搜索文档）">
            {err.status ? `${err.status} · ` : ""}
            {err.code}
          </div>
          <div class="err-msg">{err.message}</div>
          {err.hint && <div class="err-hint muted">{err.hint}</div>}
        </>
      )}
      {list.length > 0 && (
        <ul class="issue-list">
          {list.map((i, n) => {
            const tone = issueTone(i);
            return (
              <li key={n} class={`issue ${tone}`}>
                <span class={`issue-sev ${tone}`}>{tone === "warning" ? "警告" : "错误"}</span>
                <span class="issue-field mono">{i.field || "spec"}</span>
                <span class="issue-code mono muted">{i.code}</span>
                <span class="issue-msg">{i.message}</span>
                {i.hint && <span class="issue-hint muted">（{i.hint}）</span>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

export function Notice({ text, tone = "ok" }: { text?: string; tone?: "ok" | "warn" }) {
  if (!text) return null;
  return <div class={`notice ${tone}`}>{text}</div>;
}

// Action 是写按钮的统一壳：只读会话一律禁用并给出原因。
// 它不替代后端的拦截（后端仍是权威），只是让"为什么点了没用"即时可见。
export function Action(props: {
  onClick: () => void;
  busy?: boolean;
  primary?: boolean;
  danger?: boolean;
  disabled?: boolean;
  title?: string;
  children: ComponentChildren;
}) {
  const { readonly } = useSession();
  const disabled = props.disabled || props.busy || readonly;
  return (
    <button
      type="button"
      class={`btn${props.primary ? " primary" : ""}${props.danger ? " danger" : ""}`}
      disabled={disabled}
      title={readonly ? "只读会话：不允许写操作" : props.title}
      onClick={props.onClick}
    >
      {props.children}
    </button>
  );
}

// ReadOnlyHint 在页面顶部说明"为什么所有写按钮都是灰的"。
export function ReadOnlyHint() {
  const { readonly } = useSession();
  if (!readonly) return null;
  return <div class="notice warn">只读会话：只能查看，应用 / 启停 / 回滚 / 删除 / 新增对端均被禁用（登出仍然可用）。</div>;
}
