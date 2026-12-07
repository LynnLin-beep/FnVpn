package wireguard

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fnosvpn/fnosvpn/internal/domain"
	"github.com/fnosvpn/fnosvpn/internal/pki"
)

// ImportError 表示这份文件根本不是一个能解析的配置（结构缺失/读不动）。
// 字段级问题不走这里：它们以 domain.Issue 返回，好让 UI 逐项提示。
type ImportError struct{ Reason string }

func (e *ImportError) Error() string { return "import: " + e.Reason }

// dangerousKeys 是**绝对不导入**的键（小写、不含 section 前缀）。
//
// 为什么必须整条丢弃：wg-quick 是 shell 脚本，它以 root 执行 PostUp/PostDown/
// PreUp/PreDown，并把 SaveConfig 当作"退出时回写配置"的开关。一份从聊天窗口
// 粘来的 .conf 里只要有一行 `PostUp = rm -rf /`，导入就等于把 root 命令塞进
// 我们的配置目录——下一次 apply 会以 root 执行它。P1 不需要这些钩子（路由由
// 我方策略引擎接管），所以选择**拒绝导入**而非存储后写回。
var dangerousKeys = []string{"preup", "postup", "predown", "postdown", "saveconfig"}

// dangerousKeyDisplay 只用于给人看的告警文案（保留原配置里的大小写写法）。
var dangerousKeyDisplay = map[string]string{
	"preup":      "PreUp",
	"postup":     "PostUp",
	"predown":    "PreDown",
	"postdown":   "PostDown",
	"saveconfig": "SaveConfig",
}

// Sniff 判定配置类型；确定性、无副作用。
//
// 只做"像什么"的判断（决定 UI 打开哪个导入向导），不做校验：
// 真正的结构校验在 ParseClientConf 里。
func Sniff(raw []byte) (string, bool) {
	s := string(raw)
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "[interface]") && strings.Contains(low, "[peer]"):
		return "wireguard", true
	case strings.Contains(low, "<ca>") ||
		(strings.Contains(low, "client") && strings.Contains(low, "remote ") && strings.Contains(low, "dev ")):
		return "openvpn", true
	case strings.Contains(low, "ikev2") || strings.Contains(low, "remoteaddress"):
		return "ikev2", true
	}
	return "", false
}

type kv struct{ key, value string }

// parseSections 把 INI 风格配置解析成 section 列表与 `section.小写键` 对。
//
// 注释（# / ;）与空行丢弃；键统一小写（wg 的键名大小写不敏感）。
// 单行上限 1 MiB：超长行由 Scanner 报错，导入器转成 ImportError，
// 不会出现"解析到一半就当成成功"。
func parseSections(raw []byte) ([]string, []kv, error) {
	var sections []string
	var pairs []kv
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	current := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.ToLower(strings.Trim(line, "[]"))
			sections = append(sections, current)
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		pairs = append(pairs, kv{key: current + "." + strings.ToLower(strings.TrimSpace(k)), value: strings.TrimSpace(v)})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return sections, pairs, nil
}

func pick(pairs []kv, key string) string {
	for _, p := range pairs {
		if p.key == key {
			return p.value
		}
	}
	return ""
}

func countSection(sections []string, name string) int {
	n := 0
	for _, s := range sections {
		if s == name {
			n++
		}
	}
	return n
}

// sentinel 空值：密钥形状问题只报"形状不对"，绝不回显密钥内容。
func keyIssue(field, msg string) domain.Issue {
	return domain.Issue{Field: field, Code: "KEY_INVALID", Severity: domain.SeverityError, Message: msg,
		Hint: "应为 44 字符 base64（32 字节），可用 fnosvpn genkey 生成"}
}

// endpointProblem 校验 host:port 整串，与 domain 的判据同向：
// 端口必须是十进制整串且落在 1-65535；IPv6 必须是方括号形式。
func endpointProblem(ep string) (domain.Issue, bool) {
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil || host == "" {
		return domain.Issue{Field: "endpoint", Code: "ENDPOINT_INVALID", Severity: domain.SeverityError,
			Message: "Endpoint 必须是 host:port", Hint: "例如 vpn.example.com:51820"}, true
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return domain.Issue{Field: "endpoint", Code: "ENDPOINT_INVALID", Severity: domain.SeverityError,
			Message: "Endpoint 端口必须在 1-65535", Hint: "WireGuard 常用 51820"}, true
	}
	return domain.Issue{}, false
}

// ParseClientConf 解析 WireGuard 客户端配置，返回规格与告警。
//
// 返回值三态：
//   - err != nil：结构不可解析，或存在 error 级 issue（此时 iss 也一并返回，
//     供 UI 逐项展示；spec 可能是部分解析结果，调用方不得直接落库）
//   - err == nil 且 iss 只有 warning：可用，告警随 spec 一起交给前端
//   - err == nil 且 iss 为空：干净导入
//
// name 只用于告警文案（"配置 <name> …"），不参与解析。
func ParseClientConf(raw []byte, name string) (domain.WGClientSpec, []domain.Issue, error) {
	var spec domain.WGClientSpec
	var iss []domain.Issue

	sections, pairs, err := parseSections(raw)
	if err != nil {
		return spec, nil, &ImportError{Reason: "配置行过长或读取失败"}
	}
	hasIface, hasPeer := countSection(sections, "interface") > 0, countSection(sections, "peer") > 0
	if !hasIface || !hasPeer {
		return spec, nil, &ImportError{Reason: "缺少 [Interface] 或 [Peer] 段"}
	}

	priv := pick(pairs, "interface.privatekey")
	if priv == "" {
		iss = append(iss, domain.Issue{Field: "private_key", Code: "MISSING_PRIVATE_KEY", Severity: domain.SeverityError,
			Message: "配置缺少 PrivateKey", Hint: "请粘贴完整客户端配置"})
	} else if err := pki.ValidateKey(priv); err != nil {
		iss = append(iss, keyIssue("private_key", "PrivateKey 形状非法"))
	} else {
		spec.PrivateKey = priv
	}

	addrStr := pick(pairs, "interface.address")
	if addrStr == "" {
		iss = append(iss, domain.Issue{Field: "address", Code: "MISSING_ADDRESS", Severity: domain.SeverityError,
			Message: "配置缺少 Address", Hint: "例如 10.181.0.2/24"})
	} else {
		first := strings.Split(addrStr, ",")[0]
		if p, err := netip.ParsePrefix(strings.TrimSpace(first)); err == nil {
			spec.Address = p
		} else {
			iss = append(iss, domain.Issue{Field: "address", Code: "ADDRESS_INVALID", Severity: domain.SeverityError,
				Message: "Address 不是合法前缀：必须形如 10.181.0.2/24"})
		}
	}

	if dns := pick(pairs, "interface.dns"); dns != "" {
		for _, part := range strings.Split(dns, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				spec.DNS = append(spec.DNS, a)
			}
		}
	}

	spec.PeerPublicKey = pick(pairs, "peer.publickey")
	switch {
	case spec.PeerPublicKey == "":
		iss = append(iss, domain.Issue{Field: "peer_public_key", Code: "MISSING_PEER_PUBKEY", Severity: domain.SeverityError,
			Message: "对端缺少 PublicKey"})
	default:
		if err := pki.ValidateKey(spec.PeerPublicKey); err != nil {
			iss = append(iss, keyIssue("peer_public_key", "对端 PublicKey 形状非法"))
			spec.PeerPublicKey = "" // 形状坏的值不往 spec 里带
		}
	}
	if psk := pick(pairs, "peer.presharedkey"); psk != "" {
		if err := pki.ValidateKey(psk); err != nil {
			iss = append(iss, keyIssue("preshared_key", "PresharedKey 形状非法"))
		} else {
			spec.PresharedKey = psk
		}
	}

	spec.Endpoint = pick(pairs, "peer.endpoint")
	if spec.Endpoint == "" {
		iss = append(iss, domain.Issue{Field: "endpoint", Code: "MISSING_ENDPOINT", Severity: domain.SeverityError,
			Message: "缺少 Endpoint", Hint: "例如 vpn.example.com:51820"})
	} else if i, bad := endpointProblem(spec.Endpoint); bad {
		iss = append(iss, i)
		spec.Endpoint = "" // 非法端点不往 spec 里带
	}

	if ka := pick(pairs, "peer.persistentkeepalive"); ka != "" {
		if v, err := strconv.Atoi(ka); err == nil {
			spec.Keepalive = v
		}
	}

	if mtu := pick(pairs, "interface.mtu"); mtu != "" {
		if v, err := strconv.Atoi(mtu); err == nil {
			spec.MTU = v
		}
	}
	if spec.MTU == 0 {
		spec.MTU = 1420
	}

	allowed := pick(pairs, "peer.allowedips")
	var cidrs []netip.Prefix
	full := false
	for _, part := range strings.Split(allowed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "0.0.0.0/0" || part == "::/0" {
			full = true
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			cidrs = append(cidrs, p)
		} else {
			iss = append(iss, domain.Issue{Field: "allowed_ips", Code: "CIDR_INVALID", Severity: domain.SeverityWarning,
				Message: "忽略无法解析的 AllowedIPs 项：" + part})
		}
	}
	spec.SplitCIDRs = cidrs
	switch {
	case full:
		spec.Mode = domain.WGFull
	case len(cidrs) > 0:
		spec.Mode = domain.WGSplit
	default:
		spec.Mode = domain.WGLanOnly
		iss = append(iss, domain.Issue{Field: "allowed_ips", Code: "ALLOWED_EMPTY", Severity: domain.SeverityWarning,
			Message: "对端未声明 AllowedIPs，已按\"仅内网\"处理", Hint: "可在下一步手动指定要走的网段"})
	}

	// 危险钩子：只在**告警**里留痕，说明"你的配置里有会被 root 执行的东西，我们丢掉了"。
	for _, dk := range dangerousKeys {
		if pick(pairs, "interface."+dk) != "" {
			iss = append(iss, domain.Issue{Field: dk, Code: "DANGEROUS_KEY_DROPPED", Severity: domain.SeverityWarning,
				Message: "已丢弃 " + dangerousKeyDisplay[dk] + "：该键会被 wg-quick 以 root 执行",
				Hint:    "本项目的路由与钩子由策略引擎接管"})
		}
	}

	// 多对端：P1 只支持单对端，取第一个（按出现顺序），但必须告警。
	if n := countSection(sections, "peer"); n > 1 {
		iss = append(iss, domain.Issue{Field: "peer", Code: "MULTIPLE_PEERS", Severity: domain.SeverityWarning,
			Message: fmt.Sprintf("配置 %s 含 %d 个 [Peer]，P1 仅支持单对端，已取第一个", name, n),
			Hint:    "多对端请在后续版本用站点到站点（site-to-site）建模"})
	}

	if len(iss) == 0 {
		return spec, nil, nil
	}
	if domain.HasErrors(iss) {
		return spec, iss, errors.New("配置存在问题，请按提示修正")
	}
	return spec, iss, nil
}
