// Package bundle 生成「给终端用户」的客户端分发包：.conf 文本、二维码 PNG 与 README，
// 打成一个扁平 zip。它只做打包，不感知 profile/peer 的持久化模型。
package bundle

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
)

// MIMEZip 是分发包的 Content-Type。
const MIMEZip = "application/zip"

// BundleInput 是一次打包的输入。
type BundleInput struct {
	ProfileName string
	PeerName    string
	ConfText    string
	ReadmeText  string
}

const defaultReadme = "1) 安装 WireGuard 客户端\n2) 扫描 png 二维码或导入 .conf\n"

// nameReplacer 把会逃出解压目录的字符压成 `_`：
//   - `/` `\` 是路径分隔符，保留就能拼出子目录；
//   - `..` 是父目录穿越（zip slip：`../../etc/cron.d/x` 可覆盖目录外的文件）；
//   - NUL / CR / LF 用于截断或伪造条目名。
//
// 单遍替换不会再生出 `..`（替换物是 `_`），但输入里的每一处 `..` 都会被吃掉。
var nameReplacer = strings.NewReplacer(
	"/", "_",
	"\\", "_",
	"..", "_",
	"\x00", "_",
	"\n", "_",
	"\r", "_",
)

// sanitizeNamePart 把用户可控的名字压成安全的单段文件名。
func sanitizeNamePart(s string) string {
	s = nameReplacer.Replace(s)
	// 其余控制字符同样不允许进入文件名。
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// baseName 拼出 `profile-peer`。任一段为空都不影响安全性；两段都空时退化成 `client`，
// 避免产生 `-.conf` 这类怪名字。
func baseName(profile, peer string) string {
	base := sanitizeNamePart(profile) + "-" + sanitizeNamePart(peer)
	if strings.Trim(base, "-_.") == "" {
		return "client"
	}
	return base
}

// ClientBundle 生成扁平 zip：`<profile>-<peer>.conf`、`<profile>-<peer>.png`、`README.txt`。
//
// 安全约束：ConfText 非空（空配置打出来就是个坏包）；条目名经过 sanitize，
// 绝不包含路径分隔符或 `..`（zip slip 防线）。
func ClientBundle(in BundleInput) ([]byte, error) {
	if strings.TrimSpace(in.ConfText) == "" {
		return nil, fmt.Errorf("bundle: empty conf")
	}

	base := baseName(in.ProfileName, in.PeerName)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	conf, err := zw.Create(base + ".conf")
	if err != nil {
		return nil, fmt.Errorf("bundle: create conf entry: %w", err)
	}
	if _, err := conf.Write([]byte(in.ConfText)); err != nil {
		return nil, fmt.Errorf("bundle: write conf entry: %w", err)
	}

	png, err := QRPNG(in.ConfText, DefaultQRSize)
	if err != nil {
		return nil, err
	}
	img, err := zw.Create(base + ".png")
	if err != nil {
		return nil, fmt.Errorf("bundle: create png entry: %w", err)
	}
	if _, err := img.Write(png); err != nil {
		return nil, fmt.Errorf("bundle: write png entry: %w", err)
	}

	readme, err := zw.Create("README.txt")
	if err != nil {
		return nil, fmt.Errorf("bundle: create readme entry: %w", err)
	}
	readmeText := in.ReadmeText
	if strings.TrimSpace(readmeText) == "" {
		readmeText = defaultReadme
	}
	if _, err := readme.Write([]byte(readmeText)); err != nil {
		return nil, fmt.Errorf("bundle: write readme entry: %w", err)
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("bundle: close zip: %w", err)
	}
	return buf.Bytes(), nil
}
