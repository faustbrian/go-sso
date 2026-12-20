package postgres

import (
	"errors"
	"slices"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// Only the existing immutable prepared target owner creates this snapshot.
// The error must survive independently if a caller mutates its returned result.
func samlIDPLogoutOutcomeError(local []saml.LocalRevocation, cause error) error {
	if cause == nil {
		return nil
	}
	if len(local) != 0 {
		return saml.IDPLogoutError{LocalRevocations: slices.Clone(local), Cause: cause}
	}
	if errors.Is(cause, sso.ErrInvalidInput) {
		return saml.InvalidLogoutRequestError{}
	}
	return cause
}
