package oidc

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-sso"
)

// RPLogoutProviderErrorKind is a closed local category, not provider-selected
// text. Categories do not authorize a retry or establish provider session state.
type RPLogoutProviderErrorKind uint8

const (
	// RPLogoutProviderUnknown covers unrecognized errors without retaining them.
	RPLogoutProviderUnknown RPLogoutProviderErrorKind = iota
	// RPLogoutProviderDenied identifies the provider's access_denied response.
	RPLogoutProviderDenied
	// RPLogoutProviderInvalidRequest identifies an invalid_request response.
	RPLogoutProviderInvalidRequest
	// RPLogoutProviderUnavailable covers server_error and temporarily_unavailable.
	RPLogoutProviderUnavailable
)

// RPLogoutProviderError reports a correlated front-channel provider refusal.
// Its immutable category contains no error text, token, state or callback URL.
// A zero value has the unknown category. Local revocation remains authoritative;
// even an unavailable category does not permit replaying one-use logout state.
type RPLogoutProviderError struct{ kind RPLogoutProviderErrorKind }

// Kind returns the closed local classification. Nil has the unknown category.
func (e *RPLogoutProviderError) Kind() RPLogoutProviderErrorKind {
	if e == nil {
		return RPLogoutProviderUnknown
	}
	return e.kind
}

// Error returns a fixed diagnostic with no provider-controlled content.
func (e *RPLogoutProviderError) Error() string {
	switch e.Kind() {
	case RPLogoutProviderUnknown:
		// Unknown and out-of-range values share the fixed diagnostic below.
	case RPLogoutProviderDenied:
		return "sso oidc: provider declined logout"
	case RPLogoutProviderInvalidRequest:
		return "sso oidc: provider rejected logout request"
	case RPLogoutProviderUnavailable:
		return "sso oidc: provider logout unavailable"
	}
	return "sso oidc: provider logout error"
}

// ProviderErrorFor returns nil for a correlated successful return, or a typed
// RPLogoutProviderError for a correlated provider refusal. Invalid, foreign or
// canceled returns yield only OutcomeFor's validation error, never a provider
// category. The caller must supply sealed original state and trusted routing;
// this method neither checks native admission/lifetime nor consumes state.
// Existing OutcomeFor behavior and aggregate logout outcomes are unchanged.
func (c RPLogoutCallback) ProviderErrorFor(ctx context.Context, profile RPLogoutProfile, expected RPLogoutState, receivedCallbackURI string) error {
	outcome, err := c.OutcomeFor(ctx, profile, expected, receivedCallbackURI)
	if err != nil {
		return err
	}
	if outcome == OIDCLogoutProviderError {
		return &RPLogoutProviderError{kind: c.providerErrorKind}
	}
	return nil
}

func classifyRPLogoutProviderError(code string) RPLogoutProviderErrorKind {
	// This is defensive classification of the catalog's provider-error return,
	// not a required OP response: RP-Initiated Logout 1.0 section 4 forbids
	// post-logout redirection on request errors. Recognized names use RFC 6749
	// section 4.1.2.1; other provider extensions stay unknown and are discarded.
	switch code {
	case "access_denied":
		return RPLogoutProviderDenied
	case "invalid_request":
		return RPLogoutProviderInvalidRequest
	case "server_error", "temporarily_unavailable":
		return RPLogoutProviderUnavailable
	default:
		return RPLogoutProviderUnknown
	}
}

func (RPLogoutProviderError) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sso/oidc.RPLogoutProviderError(redacted)")
}
func (RPLogoutProviderError) LogValue() slog.Value {
	return slog.StringValue("sso/oidc.RPLogoutProviderError(redacted)")
}
func (RPLogoutProviderError) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (RPLogoutProviderError) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
