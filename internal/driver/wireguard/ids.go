package wireguard

import (
	"errors"
	"fmt"
	"regexp"
)

// 标识符与序号是**路径与接口名的唯一来源**，因此在这一层做形状校验：
//
//	/etc/fnosvpn/profiles/<profileID>/fnv-wg<idx>.conf
//
// 若 profileID 允许 `/`、`.`，`../../etc` 这类值就能把配置写到
// /etc/fnosvpn/profiles/ 之外（硬约束 3 要求配置只落在这个目录）。因此
// profileID 限定为小写字母/数字/下划线/连字符的 8–32 字符，不接受任何路径分量。
//
// 同理接口序号限定 1..254：0 表示"未分配"，255 越界；同时 "fnv-wg" + 序号
// 必须始终 ≤ 15 字符（IFNAMSIZ）。
var (
	profileIDRe = regexp.MustCompile(`^[a-z0-9_-]{8,32}$`)

	// ErrInvalidProfileID 表示 profileID 不是安全可用的路径分量。
	ErrInvalidProfileID = errors.New("wireguard: invalid profile id")
	// ErrInvalidIfaceIdx 表示接口序号越界。
	ErrInvalidIfaceIdx = errors.New("wireguard: interface index out of range")
)

// MinIfaceIdx/MaxIfaceIdx 是接口序号闭区间。
const (
	MinIfaceIdx = 1
	MaxIfaceIdx = 254
)

// ValidateProfileID 校验 profileID 可以安全地作为一个路径分量。
//
// 判据：`^[a-z0-9_-]{8,32}$`。不含 `/`、`.`、空格与任何控制字符，
// 因此既不能穿越目录，也不会让 wg-quick 的 "basename 即接口名" 规则失效。
func ValidateProfileID(id string) error {
	if !profileIDRe.MatchString(id) {
		return fmt.Errorf("%w: must match ^[a-z0-9_-]{8,32}$", ErrInvalidProfileID)
	}
	return nil
}

// ValidateIfaceIdx 校验接口序号在 1..254。
func ValidateIfaceIdx(idx int) error {
	if idx < MinIfaceIdx || idx > MaxIfaceIdx {
		return fmt.Errorf("%w: %d not in %d..%d", ErrInvalidIfaceIdx, idx, MinIfaceIdx, MaxIfaceIdx)
	}
	return nil
}
