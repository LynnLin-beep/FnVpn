package openvpn

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/LynnLin-beep/FnVpn/internal/domain"
)

// ParseClientOvpn 解析一份 .ovpn（客户端角色）文本，抽出连接参数与内联凭据。
//
// 为什么以"导入 .ovpn"作为客户端入口：用户手上的客户端配置可能来自任何服务端
// （本面板、别人的面板、机房发的文件），而 .ovpn 是事实标准。要求用户把
// CA/cert/key 一块块粘进来既易错又难用。
//
// 安全边界：
//   - 只接受**内联**证书（<ca>/<cert>/<key>）。引用外部路径的配置在这里没有意义
//     （那台机器上没有那些文件），直接报错而不是生成一份连不上的配置；
//   - 不解析 `script-security`/`up`/`down`/`plugin` 这类会执行命令的指令：它们被忽略
//     （导入的配置来自第三方，绝不能把它的钩子塞进我们的渲染结果里）；
//   - 任何解析失败都返回 issue，不做"猜"。
func ParseClientOvpn(text string) (domain.OpenVPNClientSpec, []domain.Issue, error) {
	var sp domain.OpenVPNClientSpec
	var iss []domain.Issue
	text = strings.ReplaceAll(text, "\r\n", "\n")

	blocks := inlineBlocks(text)
	sp.CACertPEM = blocks["ca"]
	sp.ClientCertPEM = blocks["cert"]
	sp.ClientKeyPEM = blocks["key"]
	sp.TLSCryptKey = blocks["tls-crypt"]

	remoteHost, remotePort := "", 0
	proto := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// 跳过内联块内容（已在上面抽取）。
		if strings.HasPrefix(line, "<") {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "remote":
			if remoteHost == "" && len(fields) >= 2 {
				remoteHost = fields[1]
				if len(fields) >= 3 {
					if n, err := strconv.Atoi(fields[2]); err == nil {
						remotePort = n
					}
				}
			}
		case "proto":
			if len(fields) >= 2 {
				proto = fields[1]
			}
		case "remote-cert-tls":
			if len(fields) >= 2 && fields[1] == "server" {
				sp.RemoteCertTLS = true
			}
		}
	}
	sp.RemoteHost = remoteHost
	if remotePort == 0 {
		remotePort = 1194
	}
	sp.RemotePort = remotePort
	if proto == "" {
		proto = "udp"
	}
	sp.Proto = proto

	if sp.RemoteHost == "" {
		iss = append(iss, domain.Issue{Field: "ovpn_text", Code: "REMOTE_MISSING",
			Severity: domain.SeverityError, Message: ".ovpn 里找不到 remote 指令", Hint: "至少要有 remote <host> <port>"})
	}
	for field, name := range map[string]string{
		"ca": "CA 证书", "cert": "客户端证书", "key": "客户端私钥",
	} {
		if blocks[field] == "" {
			iss = append(iss, domain.Issue{Field: "ovpn_text", Code: "INLINE_MISSING",
				Severity: domain.SeverityError,
				Message:  fmt.Sprintf(".ovpn 缺少内联 %s（<%s> 段）", name, field),
				Hint:     "请导出含证书的完整配置（inline），而不是引用外部文件的版本"})
		}
	}
	// 端口合法性
	if sp.RemotePort < 1 || sp.RemotePort > 65535 {
		iss = append(iss, domain.Issue{Field: "ovpn_text", Code: "PORT_RANGE",
			Severity: domain.SeverityError, Message: "remote 端口非法", Hint: "应在 1-65535"})
	}
	if len(iss) > 0 {
		return sp, iss, nil
	}
	if host, _, err := net.SplitHostPort(sp.RemoteHost); err == nil {
		sp.RemoteHost = host
	}
	return sp, iss, nil
}

// inlineBlocks 抽取 <tag>...</tag> 段（大小写不敏感，容忍前后空白）。
func inlineBlocks(text string) map[string]string {
	out := map[string]string{}
	for _, tag := range []string{"ca", "cert", "key", "tls-crypt", "tls-auth"} {
		open, close := "<"+tag+">", "</"+tag+">"
		lower := strings.ToLower(text)
		i := strings.Index(lower, open)
		if i < 0 {
			continue
		}
		j := strings.Index(lower[i+len(open):], close)
		if j < 0 {
			continue
		}
		out[tag] = strings.TrimSpace(text[i+len(open) : i+len(open)+j])
	}
	return out
}
