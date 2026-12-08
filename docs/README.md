# 文档索引

本目录只放**过程与规范文档**，不含代码。三份文档是有优先级的：

| 文件 | 作用 | 冲突时 |
|---|---|---|
| [`specs/2026-12-07-fnos-multi-vpn-platform-design.md`](specs/2026-12-07-fnos-multi-vpn-platform-design.md) | 设计规格：领域模型、协议驱动、策略路由、状态机、API、安全、测试分层、分期（P0–P6） | **最高权威** |
| [`plans/2026-12-07-fnosvpn-P0-P1-foundation-wireguard.md`](plans/2026-12-07-fnosvpn-P0-P1-foundation-wireguard.md) | P0+P1 实施计划（16 任务，含黄金文件与 TDD 步骤） | 服从 spec |
| [`plans/2026-12-07-fnosvpn-P2-routing-sitetosite.md`](plans/2026-12-07-fnosvpn-P2-routing-sitetosite.md) | P2 实施计划（18 任务，含 R1–R3 全局裁定） | 服从 spec |
| [`specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md`](specs/2026-12-08-fnosvpn-P2-real-machine-checklist.md) | **真机验收清单**：CI 无法覆盖的项（nft 语法接受度、SO_MARK 生效、双 NAS 互通…） | 上架前必过 |

## 还没写的

- P3（OpenVPN）/ P4（IKEv2）/ P5（运维面与打包加固）/ P6（打磨）的计划：按 `spec §17` 的出口标准另立文档。
- ADR：目前决策记录在 spec 的「决策记录」段（D1–D13）与 P2 计划的「全局裁定 R1–R3」里。

## 阅读顺序建议

1. 想用：根 `README.md` → `fnosvpn/README.md`
2. 想改：`specs/...design.md` 的 §5–§9（架构/协议/路由/状态机）→ 对应 plan 的任务
3. 想上真机：`specs/2026-12-08-...checklist.md`
