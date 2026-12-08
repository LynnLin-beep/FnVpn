-- 0003_policy_runtime: 策略的运行时活动出口。落库原因：switchback=auto 的 hold-down
-- 需要「该出口从何时起生效」，进程重启后若丢失会立刻回切、产生规则抖动。
-- 健康状态本身不落库（重启重新探测，unknown→up 更诚实）。
CREATE TABLE policy_runtime (
  policy_id TEXT PRIMARY KEY REFERENCES policies(id) ON DELETE CASCADE,
  profile_id TEXT NOT NULL DEFAULT '',   -- '' = 直连
  since INTEGER NOT NULL DEFAULT 0
);

-- 全局裁定 R1（2026-12-07）：全候选不可用时默认"阻断"而非直连。
-- 存字符串 block|direct 而不是布尔：block 是安全默认（隐私流量静默回明文出口是致命失败），
-- direct 必须是用户的显式选择；未来若再加第三种语义不需要再改表结构。
-- 默认值放在列定义上，老库由本迁移补齐，新写入由 store 归一（空值落 'block'）。
ALTER TABLE policies ADD COLUMN on_all_down TEXT NOT NULL DEFAULT 'block';
