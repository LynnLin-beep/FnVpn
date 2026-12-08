// 规则集安全门禁（P2）：纯判据在 gate-logic.ts（可无浏览器回归），
// 这里只加"拉一次 routing/state"的 hook。页面与全局条共用同一个判据函数，
// 避免"横幅说不可信、按钮却能点"这种自相矛盾的界面。

import { useEffect, useState } from "preact/hooks";
import * as api from "./api";
import { applyBlockReason, applyReady, previewedHashAfterPreview, refreshPlanAfterStale, verifyTone } from "./gate-logic";

export { applyBlockReason, applyReady, previewedHashAfterPreview, refreshPlanAfterStale, verifyTone };

// useRoutingGate 拉一次规则集状态并暴露刷新入口。
//
// 观测失败不是页面级错误（fail-closed 也正是这个意思）：错误留在 err 里由页面展示，
// state 保持 null → applyBlockReason 返回"尚未读取"，按钮仍然禁用。
export function useRoutingGate(): {
  state: api.RoutingState | null;
  err: api.ApiError | null;
  loading: boolean;
  refresh: () => Promise<void>;
} {
  const [state, setState] = useState<api.RoutingState | null>(null);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [loading, setLoading] = useState(false);

  async function refresh() {
    setLoading(true);
    try {
      setState(await api.routingState());
      setErr(null);
    } catch (e) {
      setErr(api.toApiError(e));
      setState(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { state, err, loading, refresh };
}
