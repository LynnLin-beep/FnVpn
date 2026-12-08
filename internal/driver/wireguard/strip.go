package wireguard

import (
	"bufio"
	"strings"
)

// wgNativeInterfaceKeys 是 `wg setconf`/`wg syncconf` 认识的 [Interface] 键。
//
// 与 wg-quick 的区别：Address / DNS / MTU / Table / PostUp / PostDown 都是
// **wg-quick 专属**（它自己读这些键去做 ip/dns/route 操作），`wg syncconf`
// 读到会直接报 unknown key 并拒绝整份文件。所以热同步前必须剥掉它们。
var wgNativeInterfaceKeys = map[string]bool{
	"privatekey": true,
	"listenport": true,
	"fwmark":     true,
}

// StripToWGNative 生成 `wg syncconf` 可直接消费的原生配置：
// 去掉 wg-quick 专属键（Address/DNS/MTU/Table/PostUp 等），保留 Interface 的
// PrivateKey/ListenPort/FwMark 与全部 [Peer] 段。
//
// [Peer] 段原样保留：wg 原生面没有任何需要剔除的键，而 AllowedIPs/PresharedKey/
// PersistentKeepalive 都必须原样交给内核。注释行丢弃（wg 会忽略，留着只是噪音）。
//
// 纯函数：输出只依赖入参，且对已经是原生格式的输入幂等。
func StripToWGNative(conf string) (string, error) {
	var b strings.Builder
	inIface, inPeer := false, false
	sc := bufio.NewScanner(strings.NewReader(conf))
	// 单行上限与导入器一致（1 MiB）：配置文件行不会更长，超长说明输入异常。
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.Trim(line, "[]"))
			inIface, inPeer = sec == "interface", sec == "peer"
			if inIface {
				b.WriteString("[Interface]\n")
			} else if inPeer {
				b.WriteString("\n[Peer]\n")
			}
			// 其它段（例如 wg-quick 未来新增的段）整段丢弃：原生面不认识它们。
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if inIface && !wgNativeInterfaceKeys[strings.ToLower(key)] {
			continue
		}
		if inIface || inPeer {
			b.WriteString(key + " = " + strings.TrimSpace(v) + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()) + "\n", nil
}
