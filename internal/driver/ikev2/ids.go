package ikev2

import (
	"errors"
	"fmt"
	"regexp"
)

var profileIDRe = regexp.MustCompile(`^[a-z0-9_-]{8,32}$`)

var ErrInvalidProfileID = errors.New("ikev2: invalid profile id")

func ValidateProfileID(id string) error {
	if !profileIDRe.MatchString(id) {
		return fmt.Errorf("%w: must match ^[a-z0-9_-]{8,32}$", ErrInvalidProfileID)
	}
	return nil
}
