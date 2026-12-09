// 校验"应用挂载点 → API 基址"的推断规则。
//
// 这条规则出过一次线上故障：网关把应用挂在 /app/fnosvpn（无尾斜杠）时，
// 旧实现用 new URL(".", href) 得到 /app，请求全打到网关不认识的前缀 → 404 not_found，
// 而界面把探测失败当成"未登录"，于是看起来是"能进登录页、一登录就 404"。
import { apiBaseFrom } from "../src/base.ts";

const cases: { path: string; want: string; note: string }[] = [
  { path: "/", want: "", note: "站点根" },
  { path: "/app/fnosvpn", want: "/app/fnosvpn", note: "无尾斜杠的挂载点（曾出故障）" },
  { path: "/app/fnosvpn/", want: "/app/fnosvpn", note: "带尾斜杠的挂载点" },
  { path: "/app/fnosvpn/index.html", want: "/app/fnosvpn", note: "直接打开 index.html" },
  { path: "/fnosvpn/", want: "/fnosvpn", note: "单段前缀" },
  { path: "/app/fnosvpn/deep/path", want: "/app/fnosvpn/deep/path", note: "更深的挂载点按目录处理" },
];

let bad = 0;
for (const c of cases) {
  const got = apiBaseFrom(c.path);
  if (got !== c.want) {
    console.error(`✗ ${c.note}: apiBaseFrom(${JSON.stringify(c.path)}) = ${JSON.stringify(got)}，期望 ${JSON.stringify(c.want)}`);
    bad++;
  }
}
if (bad > 0) {
  console.error(`check-apibase: ${bad} 条失败`);
  process.exit(1);
}
console.log("check-apibase: OK（6 条挂载点推断全过，含无尾斜杠这个故障场景）");
