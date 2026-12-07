package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/driver"
	"github.com/fnosvpn/fnosvpn/internal/exec"
)

// 命令超时。wg-quick up/down 要建/拆接口、跑 ip 与 DNS 钩子，给 30s；
// syncconf 只改内核里的对端集合，20s 足够——它也不该被"慢 DNS"拖住。
const (
	upTimeout       = 30 * time.Second
	downTimeout     = 30 * time.Second
	syncconfTimeout = 20 * time.Second
	// ipRouteTimeout：主表路由是本地 netlink 调用，5s 与 policy.opTimeout 同量级。
	ipRouteTimeout = 5 * time.Second
)

// ipBin 是 /usr/sbin/ip 的绝对路径（exec allowlist 内）。站点路由由**本包**产出 argv，
// 因此路径常量也由本包声明一份；不允许走 PATH 查找（那等于允许被同名程序劫持）。
const ipBin = "/usr/sbin/ip"

// wgDriver 是 WireGuard 协议驱动。P1 只需要 Plan；运行期探测（接口是否存在、
// handshake 时间）属于 P2，届时会以 Probe 方法扩展同一个类型。
type wgDriver struct{}

// New 返回 WireGuard 驱动实例。
func New() driver.Driver { return &wgDriver{} }

// init 自注册：谁 import 了本包，谁就拿到了 wireguard 驱动。
//
// 没有它，上层 `driver.Get(domain.ProtoWireGuard)` 永远返回 ok=false，
// 所有 BuildPlan 都会以 "driver not registered" 失败。注册放在 init 而不是
// main 里，是为了让任何入口（serve / CLI / 测试）都不必记得手工接线。
func init() { driver.Register(New()) }

func (d *wgDriver) Protocol() domain.Protocol { return domain.ProtoWireGuard }

// ArtifactStrippedPath 是给 `wg syncconf` 用的原生配置文件。
//
// 与 wg-quick 的 .conf 分开存：同一份内容不能既给 wg-quick 又给 syncconf
// （前者需要 Address/MTU/Table，后者见到这些键会拒绝），所以 Plan 同时产出两份。
func ArtifactStrippedPath(profileID string, idx int) string {
	return fmt.Sprintf("%s/%s.wg.conf", ProfileDir(profileID), IfaceName(idx))
}

// Plan 生成该 profile 的全部文件与命令序列。纯函数：不写盘、不执行、不读环境。
//
// 命令策略：
//   - Generation == 0（首次）：`wg-quick up <conf>` —— 建接口、配地址、按 Table=off 不写路由；
//   - Generation > 0（已有代际）：`wg syncconf <iface> <stripped>` —— 只热更新对端集合，
//     不重建接口，因此不会打断已有的其它连接（尤其是服务端上几十个对端）。
//
// 任何一步失败都返回 error 且**不返回**半份产物：调用方拿到的 Artifacts 要么可用，
// 要么为空（空产物也不会被 control 层写盘）。
func (d *wgDriver) Plan(p domain.Profile, peers []domain.Peer) (driver.Artifacts, error) {
	var arts driver.Artifacts
	// profileID 直接决定配置路径（/etc/fnosvpn/profiles/<id>/…），必须在拼路径**之前**
	// 校验形状：`../etc` 这类值会逃出 profile 目录（硬约束 3）。
	if err := ValidateProfileID(p.ID); err != nil {
		return arts, err
	}
	if p.Protocol != "" && p.Protocol != domain.ProtoWireGuard {
		return arts, fmt.Errorf("wireguard: profile protocol %q is not wireguard", p.Protocol)
	}
	// TableID 是接口序号与配置路径的唯一来源。0 表示"还没分配"：
	// 照渲染会得到 fnv-wg0，与其它未分配实例撞名，因此必须拒绝。
	if err := ValidateIfaceIdx(p.TableID); err != nil {
		if p.TableID < MinIfaceIdx {
			return arts, errors.New("wireguard: profile idx not allocated (table_id=0)")
		}
		return arts, err
	}
	iface := IfaceName(p.TableID)
	confPath := ConfPath(p.ID, p.TableID)
	strippedPath := ArtifactStrippedPath(p.ID, p.TableID)

	var rendered string
	var err error
	switch spec := p.Spec.(type) {
	case domain.WGServerSpec:
		if p.Role != "" && p.Role != domain.RoleServer {
			return arts, fmt.Errorf("wireguard: server spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("wireguard: invalid server spec: %s", firstIssue(iss))
		}
		// no_masquerade 的语义是「让对端自己知道回程路由」，它只有在对端带了远端网段时
		// 才成立。开着它却没有任何站点对端 = 对端会把 NAS 的私网地址当源地址收到，
		// 回程无路由 —— 配置 100% 不通，且现象是「握手成功但访问不了」，必须提前拒。
		//
		// 判定放在 Plan 而不是 WGServerSpec.Validate：Validate 的签名没有 peers，
		// 而这是一条**跨对象**（spec × peers）的一致性约束。
		if spec.NoMasquerade && !anySitePeer(peers) {
			return arts, fmt.Errorf("wireguard: no_masquerade 需要至少一个带远端网段（非 /32）的站点对端")
		}
		rendered, err = RenderServer(spec, peers, iface)
	case domain.WGClientSpec:
		if p.Role != "" && p.Role != domain.RoleClient {
			return arts, fmt.Errorf("wireguard: client spec with role %q", p.Role)
		}
		if iss := spec.Validate(); domain.HasErrors(iss) {
			return arts, fmt.Errorf("wireguard: invalid client spec: %s", firstIssue(iss))
		}
		rendered, err = RenderClient(spec, iface)
	default:
		return arts, errors.New("wireguard: spec type mismatch with protocol/role")
	}
	if err != nil {
		return arts, err
	}

	stripped, err := StripToWGNative(rendered)
	if err != nil {
		return arts, err
	}

	arts.Files = append(arts.Files,
		driver.File{Path: confPath, Data: []byte(rendered), Mode: 0o600},
		driver.File{Path: strippedPath, Data: []byte(stripped), Mode: 0o600},
	)

	if p.Generation == 0 {
		// 首次：创建接口并配地址。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg-quick", "up", confPath},
			Timeout: upTimeout,
		})
	} else {
		// 已有代际：热同步对端，不重启接口（不断其他连接）。
		arts.Commands = append(arts.Commands, exec.Command{
			Argv:    []string{"/usr/bin/wg", "syncconf", iface, strippedPath},
			Timeout: syncconfTimeout,
		})
	}

	// 站点到站点的主表路由：远端子网必须能在 main 表里找到隧道，否则 LAN 客户端与
	// 其它对端的流量无处可去（它们没有 mark，不命中任何 fwmark 规则）。
	//
	// **必须追加在最后**：接口不存在时 `ip route replace … dev fnv-wgN` 直接失败，
	// 而 wg-quick up 才是建接口的那一步（syncconf 分支同理依赖接口已存在）。
	arts.Commands = append(arts.Commands, SiteRoutes(peers, iface)...)
	return arts, nil
}

// SiteRoutes 为每个非 /32 的对端子网生成一条幂等的主表路由。
//
// 归并后再下发：两个对端声明 192.168.50.0/24 与 192.168.50.128/25 时，只应有一条
// route（否则第二条会覆盖第一条的部分前缀，回滚也无法逐条撤销）。
// 归并算法只在 domain.MergeCIDRs 有一份（本包不能 import policy：policy 反向
// import 了本包拿 IfaceName，环）。
//
// /32 不产生路由：那是隧道内地址，由接口自己所在的网段覆盖（wg-quick 的 Address）。
// 用 `route replace` 而不是 `route add`：重复 apply 必须幂等（add 会 EEXIST 失败）。
func SiteRoutes(peers []domain.Peer, iface string) []exec.Command {
	var cidrs []netip.Prefix
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if c.IsValid() && c.Bits() < 32 {
				cidrs = append(cidrs, c)
			}
		}
	}
	merged := domain.MergeCIDRs(cidrs)
	out := make([]exec.Command, 0, len(merged))
	for _, c := range merged {
		out = append(out, exec.Command{
			Argv:    []string{ipBin, "-4", "route", "replace", c.String(), "dev", iface},
			Timeout: ipRouteTimeout,
		})
	}
	return out
}

// anySitePeer 判定是否存在「站点类型且带非 /32 网段」的启用对端。
//
// 判据要三条同时成立（启用 + 未吊销 + 真带远端网段）：只有 device 对端的服务端
// 开 no_masquerade 是纯误配（设备接入必须 masquerade，否则对端收到私网源地址）。
func anySitePeer(peers []domain.Peer) bool {
	for _, p := range peers {
		if !p.Enabled || p.RevokedAt != nil || p.Kind != domain.PeerSite {
			continue
		}
		for _, c := range p.AllowedCIDRs {
			if c.Bits() < 32 {
				return true
			}
		}
	}
	return false
}

// firstIssue 取第一条 error 级 issue 的字段与文案。
// 只拼 Field/Message：Issue 里不含密钥材料（见 domain 的校验文案）。
func firstIssue(iss []domain.Issue) string {
	for _, i := range iss {
		if i.Severity == domain.SeverityError {
			return i.Field + ": " + i.Message
		}
	}
	return ""
}

// DownCommands 返回停止该实例所需的命令（供 control 的 Stop 使用）。
//
// P1 无条件 down（DryRun 下安全）；P2 改为状态感知：只有观测到接口存在才 down。
// 返回值是**新切片**，每次调用互不共享，避免调用方修改后污染后续调用。
//
// 与 Plan 同样先校验 profileID/idx：非法 ID 无法产生过合法配置，因此返回**空切片**
// （fail-safe 的 no-op），而不是把 `../` 拼进 wg-quick 的路径去撞到别的 conf。
func DownCommands(profileID string, idx int) []exec.Command {
	if ValidateProfileID(profileID) != nil || ValidateIfaceIdx(idx) != nil {
		return []exec.Command{}
	}
	return []exec.Command{{
		Argv:    []string{"/usr/bin/wg-quick", "down", ConfPath(profileID, idx)},
		Timeout: downTimeout,
	}}
}
