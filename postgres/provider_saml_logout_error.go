package postgres

import (
	"errors"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// Select the error shape from the same authoritative projection as the result.
// Remote support, cancellation and provider receipt ambiguity cannot replace
// the independently selected local session outcome.
func samlLogoutOutcomeError(local saml.LocalRevocation, cause error) error {
	if cause == nil {
		return nil
	}
	if local.Validate() == nil {
		return saml.LogoutError{LocalRevocation: local, Cause: cause}
	}
	if errors.Is(cause, sso.ErrInvalidInput) {
		return saml.InvalidLogoutRequestError{}
	}
	return cause
}
