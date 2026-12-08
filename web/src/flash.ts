// flash 是"跨页的一次性提示"。
//
// 为什么需要它：删除实例后必须回到列表页（详情页的对象已经不存在了），而"删掉了哪个
// 实例、编号不回收"这条提示属于上一页的动作，路由切换后详情页的状态已经销毁。
//
// 用模块级变量而不是 sessionStorage：它只在一次前端会话内有效，刷新即丢（不需要跨
// 刷新存活），也就不写任何浏览器存储 —— 与"控制台不落盘、不回写浏览器存储"的口径一致。
let pending = "";

export function setFlash(text: string) {
  pending = text;
}

// takeFlash 取出并清空（消费式，避免同一条提示在多次进入列表页时反复出现）。
export function takeFlash(): string {
  const text = pending;
  pending = "";
  return text;
}
