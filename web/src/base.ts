// 挂载点推断（纯函数、无 DOM 依赖）：被 api.ts 使用，也被 scripts/check-apibase.mts 直接测试。
//
// 为什么要单独一个文件：api.ts 在模块加载期就访问 window，Node 里跑测试会直接炸；
// 把这段规则抽出来，才能在没有浏览器的环境里回归它。
export function apiBaseFrom(pathname: string): string {
  const p = pathname.replace(/\/+$/, ""); // 去掉尾部斜杠
  if (p === "") return "";
  const last = p.slice(p.lastIndexOf("/") + 1);
  // 末段是 index.html / app.js 这类文件 ⇒ 取它的目录；否则整个路径就是挂载点。
  if (/\.[A-Za-z0-9]+$/.test(last)) {
    return p.slice(0, p.lastIndexOf("/"));
  }
  return p;
}
