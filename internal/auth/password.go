package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// ErrPasswordTooShort 表示口令长度不足 SetPassword 的下限（MinPasswordLen）。
var ErrPasswordTooShort = errors.New("password too short")

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16

	// 解码侧边界：库里存的编码串**不可信**（DB 被改、迁移写坏、旧版本产物、备份串版本）。
	// 越界一律报错、绝不交给 argon2，理由逐条：
	//   - keyLen=0 → blake2b.New 返回 nil digest → argon2 内 SIGSEGV（进程级 panic）；
	//   - t=0 / p=0 → argon2 主动 panic；
	//   - p>255 → uint8(p) 会静默截断成别的并发度；
	//   - 过短的 salt/key 让"派生后比较"失去意义（空对空恒真）。
	minKeyLen  = 16
	minSaltLen = 8
	minMemory  = 8 * 1024
	maxMemory  = 1 << 20
	maxTime    = 10
	maxThreads = 64
)

func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 校验口令。编码串解析失败、参数越界、salt/key 过短一律返回错误（不 panic）。
// 比较前先做长度检查：长度不等直接 false，不进入恒定时间比较。
func VerifyPassword(encoded, pw string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, fmt.Errorf("unsupported hash format")
	}
	var m, t, p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	if m < minMemory || m > maxMemory {
		return false, fmt.Errorf("argon2 memory %d out of range [%d,%d]", m, minMemory, maxMemory)
	}
	if t < 1 || t > maxTime {
		return false, fmt.Errorf("argon2 time %d out of range [1,%d]", t, maxTime)
	}
	if p < 1 || p > maxThreads {
		return false, fmt.Errorf("argon2 threads %d out of range [1,%d]", p, maxThreads)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	if len(salt) < minSaltLen {
		return false, fmt.Errorf("argon2 salt too short: %d bytes (want >= %d)", len(salt), minSaltLen)
	}
	if len(want) < minKeyLen {
		return false, fmt.Errorf("argon2 key too short: %d bytes (want >= %d)", len(want), minKeyLen)
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, uint8(p), uint32(len(want)))
	if len(got) != len(want) { // 防御性：派生长度由参数决定，这里只兜住未来改动
		return false, nil
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
