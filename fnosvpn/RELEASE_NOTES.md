# 0.1.1

元数据与署名调整，无功能变化。

- 开发者 / 发布者 / 源作者 / LICENSE 版权人统一为 **LynnLin-beep**
- 打包链路固定工具链（Go 1.23.4 + Node 24），版本号单一来源（`scripts/version.sh` 读 `fnpack.json`）
- 构建产物可复现：CI 会比对「源码构建」与「仓库内 fpk」；Release 只发布仓库内 fpk

# 0.1.0

首个公开版本。

## 功能

- **WireGuard 服务端**：多对端、可选预共享密钥、站点到站点子网、热加对端（`wg syncconf`，不断其它连接）、
  二维码与配置一次性分发。
- **WireGuard 客户端**：全量 / 分流 / 仅内网三档；`Table = off`，路由由策略引擎接管。
- **变更事务**：Plan（文件 + 命令 + 规则 diff）→ Apply（`plan_hash` 防 TOCTOU）→ 失败自动回滚到快照。
- **策略路由**：源 / 目标 / 端口 / 进程（cgroup v2）/ 兜底 分类；候选隧道有序、健康探测、故障切换与
  回切（auto/manual/never）；`on_all_down` 可选「阻断（推荐）」或「直连」。
- **站点到站点**：对端网段宣告、`no_masquerade`、双向网段冲突检测、陈旧网段精确撤销。
- **运维面**：环境体检、变更预览、事件与审计、路由自检（`ip route get ... mark`）、只读会话。

## 安装

应用中心安装后，需要执行一次 root 侧安装（放置 systemd unit 与极窄 sudoers）：

```bash
sudo /var/apps/fnosvpn/target/scripts/install.sh
```

首次启动的管理员口令只打印一次：`journalctl -u fnosvpn | grep 初始口令`。

## 已知问题

- 仅支持 WireGuard；OpenVPN / IKEv2 未实现。
- 无 boot_guard：重启不会自动拉起隧道。
- 真机未在 CI 验证，请按《真机验收清单》核对后再上生产。
- IPv6 站点路由未支持。
