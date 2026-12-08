package auth

import (
	"crypto/subtle"

	"github.com/fnosvpn/fnosvpn/internal/store"
)

const CSRFHeader = "X-CSRF-Token"

func CheckCSRF(sess *store.Session, got string) bool {
	if sess == nil || sess.CSRF == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sess.CSRF), []byte(got)) == 1
}
