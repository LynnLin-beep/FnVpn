package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// ErrEmptyPayload 表示二维码载荷为空。空载荷不能生成二维码：一张空白（能扫但内容为空）
// 的二维码会让人以为导入成功，实际配置是空的，属于静默失败。
var ErrEmptyPayload = errors.New("bundle: empty qr payload")

// DefaultQRSize 是未指定（或指定非法）尺寸时使用的像素边长。
const DefaultQRSize = 320

// QRPNG 把 text 渲染成 PNG 二维码。
//
// size <= 0 时回退到 DefaultQRSize。载荷为空（含全空白）直接返回 ErrEmptyPayload，
// 绝不生成空白码；载荷过长等编码错误原样返回。
func QRPNG(text string, size int) ([]byte, error) {
	if strings.TrimSpace(text) == "" {
		return nil, ErrEmptyPayload
	}
	if size <= 0 {
		size = DefaultQRSize
	}
	q, err := qrcode.New(text, qrcode.Medium)
	if err != nil {
		return nil, fmt.Errorf("bundle: qr encode: %w", err)
	}
	var buf bytes.Buffer
	if err := q.Write(size, &buf); err != nil {
		return nil, fmt.Errorf("bundle: qr write: %w", err)
	}
	return buf.Bytes(), nil
}
