package openvpn

import (
	"errors"
	"fmt"
	"regexp"
)

// profileIDRe 与 wireguard 驱动保持一致：profileID 直接参与配置路径拼接，
// 必须在拼路径之前校验形状（`../etc` 这类值会逃出 profile 目录）。
var profileIDRe = regexp.MustCompile(`^[a-z0-9_-]{8,32}$`)

var (
	ErrInvalidProfileID = errors.New("openvpn: invalid profile id")
	ErrInvalidIfaceIdx  = errors.New("openvpn: invalid iface idx")
)

const (
	MinIfaceIdx = 1
	MaxIfaceIdx = 254
)

func ValidateProfileID(id string) error {
	if !profileIDRe.MatchString(id) {
		return fmt.Errorf("%w: must match ^[a-z0-9_-]{8,32}$", ErrInvalidProfileID)
	}
	return nil
}

func ValidateIfaceIdx(idx int) error {
	if idx < MinIfaceIdx || idx > MaxIfaceIdx {
		return fmt.Errorf("%w: %d not in %d..%d", ErrInvalidIfaceIdx, idx, MinIfaceIdx, MaxIfaceIdx)
	}
	return nil
}

// IfaceName 生成 tun 设备名。IFNAMSIZ 上限 15 个可见字符：fnv-ovpn254 = 11 ✓。
func IfaceName(idx int) string { return fmt.Sprintf("fnv-ovpn%d", idx) }
