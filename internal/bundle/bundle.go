// Package bundle 生成「给终端用户」的客户端分发包：.conf 文本、二维码 PNG 与 README，
// 打成一个扁平 zip。它只做打包，不感知 profile/peer 的持久化模型。
package bundle

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// MIMEZip 是分发包的 Content-Type。
const MIMEZip = "application/zip"

// ErrUnsafeName 表示清理后仍拼出了不安全的 zip 条目名（fail-closed，拒绝打包）。
var ErrUnsafeName = errors.New("bundle: unsafe zip entry name")

// BundleInput 是一次打包的输入。
type BundleInput struct {
	ProfileName string
	PeerName    string
	ConfText    string
	ReadmeText  string
}

const (
	defaultReadme    = "1) 安装 WireGuard 客户端\n2) 扫描 png 二维码或导入 .conf\n"
	fallbackNamePart = "peer"
)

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

// safeNamePart 把用户可控的名字压成安全的单段文件名。
//
// 顺序是刻意的（I4）：先替换危险字符，**再**去掉首尾的点与空格。若把「去点」放在
// 替换之前/之后搞反，`a.` 这类名字会在拼上 `.conf` 后变成 `a.-..conf`——清洗完
// 反而又长出一个 `..`。
func safeNamePart(s string) string {
	s = nameReplacer.Replace(s)
	// 其余控制字符同样不允许进入文件名。
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	s = strings.Trim(s, ". ")
	if s == "" {
		return fallbackNamePart
	}
	return s
}

// safeEntryName 拼上扩展名，并做**最后一道断言**：
// 条目名不含 `..`、不含路径分隔符、不含控制字符。清理逻辑即使将来被改坏，
// 这一层也会 fail-closed 拒绝打包，而不是把穿越名字交给解压器。
func safeEntryName(base, ext string) (string, error) {
	name := base + ext
	if name == "" ||
		strings.Contains(name, "..") ||
		strings.ContainsAny(name, `/\`) ||
		strings.ContainsAny(name, "\x00\n\r") {
		return "", fmt.Errorf("%w: %q", ErrUnsafeName, name)
	}
	return name, nil
}

// baseName 拼出 `profile-peer`（两段各自清理，故恒非空）。
func baseName(profile, peer string) string {
	return safeNamePart(profile) + "-" + safeNamePart(peer)
}

// ClientBundle 生成扁平 zip：`<profile>-<peer>.conf`、`<profile>-<peer>.png`、`README.txt`。
//
// 安全约束：ConfText 非空（空配置打出来就是个坏包）；条目名经 safeNamePart 清理 +
// safeEntryName 终检，绝不包含路径分隔符、`..` 或控制字符（zip slip 防线）。
func ClientBundle(in BundleInput) ([]byte, error) {
	if strings.TrimSpace(in.ConfText) == "" {
		return nil, fmt.Errorf("bundle: empty conf")
	}

	base := baseName(in.ProfileName, in.PeerName)
	confName, err := safeEntryName(base, ".conf")
	if err != nil {
		return nil, err
	}
	pngName, err := safeEntryName(base, ".png")
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	conf, err := zw.Create(confName)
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
	img, err := zw.Create(pngName)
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
