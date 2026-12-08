import { createContext } from "preact";
import { useContext } from "preact/hooks";

// Session 是全局条要用的三件事：会话是否只读、是否 DryRun、后端版本。
// 只读会话下所有写按钮都必须禁用（后端也会 403 READONLY_SESSION，这里是提前告知）。
export type Session = { readonly: boolean; dry_run: boolean; version: string };

export const SessionContext = createContext<Session>({ readonly: false, dry_run: false, version: "" });

export function useSession(): Session {
  return useContext(SessionContext);
}
