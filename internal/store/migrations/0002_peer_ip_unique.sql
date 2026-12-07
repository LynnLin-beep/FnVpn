-- 同一实例内隧道地址必须唯一。
--
-- 背景：分配 IP 是"读现有对端 → 挑最小空闲地址 → 插入"，两步之间没有锁。
-- 两个并发创建请求可能各自挑中同一个地址，而只靠应用层检查永远堵不住这个窗口
-- （读-改-写竞态）。唯一索引是最终裁决：第二个插入拿到 UNIQUE 冲突，
-- store.classifyErr 把它归一成 ErrDuplicate，API 层据此换一个地址重试一次
-- （见 internal/api/handlers_peers.go 的 createPeerWithIPRetry）。
--
-- tunnel_ip 为空串表示"这个对端没有隧道地址"（例如站点对端尚未配置），
-- 空串之间不该互相冲突，所以用部分索引把它们排除在唯一性之外。
-- IF NOT EXISTS 保证这条迁移可以重复执行（迁移器本身也会跳过已登记版本）。
CREATE UNIQUE INDEX IF NOT EXISTS uniq_peers_profile_ip
  ON peers(profile_id, tunnel_ip) WHERE tunnel_ip <> '';
