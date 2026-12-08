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

// ErrBadSize 表示请求的二维码边长超出允许范围。
var ErrBadSize = errors.New("bundle: qr size out of range")

// 二维码边长（像素）。
//
// 语义：`size <= 0`（含 0 与负数）表示「用默认值」DefaultQRSize；
// 显式给的正数必须落在 [MinQRSize, MaxQRSize] 内，越界返回 ErrBadSize。
// 下界挡的是「小到扫不出来」的码，上界挡的是「一张 PNG 几百 MB」的内存放大。
const (
	DefaultQRSize = 320
	MinQRSize     = 64
	MaxQRSize     = 2048
)

// QRPNG 把 text 渲染成 PNG 二维码。
//
// 载荷为空（含全空白）直接返回 ErrEmptyPayload，绝不生成空白码；
// size 语义见 DefaultQRSize / MinQRSize / MaxQRSize；编码错误原样返回。
func QRPNG(text string, size int) ([]byte, error) {
	if strings.TrimSpace(text) == "" {
		return nil, ErrEmptyPayload
	}
	if size <= 0 {
		size = DefaultQRSize
	}
	if size < MinQRSize || size > MaxQRSize {
		return nil, fmt.Errorf("%w: size %d not in [%d, %d]", ErrBadSize, size, MinQRSize, MaxQRSize)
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
