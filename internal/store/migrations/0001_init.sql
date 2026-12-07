-- 0001_init: 全量初始 schema。
--
-- 刻意一次建全（含 P2 才启用的 policies / policy_hops），避免上线后再改表；
-- 迁移器对每条迁移在单事务内执行并登记 schema_migrations，失败整体回滚。
--
-- 安全边界：spec_enc / preshared_key_enc / cred_enc 只存 secrets.Sealer 的密文，
-- 任何明文密钥都不得写进这些列。

CREATE TABLE profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL,
  role TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  autostart INTEGER NOT NULL DEFAULT 0,
  boot_guard INTEGER NOT NULL DEFAULT 1,
  spec_enc BLOB NOT NULL,
  spec_meta TEXT NOT NULL DEFAULT '{}',
  generation INTEGER NOT NULL DEFAULT 0,
  iface TEXT NOT NULL DEFAULT '',
  table_id INTEGER NOT NULL DEFAULT 0,
  mark INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'draft',
  state_reason TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE peers (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  pubkey TEXT NOT NULL DEFAULT '',
  preshared_key_enc BLOB,
  tunnel_ip TEXT NOT NULL DEFAULT '',
  allowed_cidrs TEXT NOT NULL DEFAULT '[]',
  cert_serial TEXT NOT NULL DEFAULT '',
  cred_enc BLOB,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE(profile_id, name)
);
CREATE INDEX idx_peers_profile ON peers(profile_id);

-- P2 才启用：策略与跳点。
CREATE TABLE policies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  classifier TEXT NOT NULL, health TEXT NOT NULL DEFAULT '{}',
  switchback TEXT NOT NULL DEFAULT 'auto', sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE policy_hops (
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  priority INTEGER NOT NULL, profile_id TEXT,
  PRIMARY KEY (policy_id, priority)
);

-- 事件/审计：同一张表，kind 区分；审计记录不可删。
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
  profile_id TEXT, peer_id TEXT, policy_id TEXT,
  message TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_events_at ON events(at DESC);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  ua TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
  csrf TEXT NOT NULL, readonly INTEGER NOT NULL DEFAULT 0
);

-- 隧道编号分配：行一旦写入即视为占用（含 released=1 的已释放行）。
-- AllocateIdx 只挑"整行不存在"的最小 1..254；ReleaseIdx 只置 released=1，不回收。
-- P1 不做压缩整理：254 即产品上限（P2 再加整理命令）。
CREATE TABLE idx_alloc (
  idx INTEGER PRIMARY KEY, profile_id TEXT NOT NULL, released INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_idx_alloc_profile ON idx_alloc(profile_id);

CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);

-- 注意：schema_migrations 不在这里建。它由 Migrate 自己 bootstrap（先有版本表才能
-- 记账，鸡生蛋），本文件只负责业务表。
