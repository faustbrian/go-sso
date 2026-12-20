package sso

import (
	"fmt"
	"net/http"
	"slices"
)

// OIDCUserInfoPolicySpec selects only same-origin HTTPS GET JSON UserInfo and
// exact mapped scalar names. It is trusted deployment configuration, never a
// browser, provider-response or discovery-selected endpoint. Claims has 1..3
// unique names; sub is always required by the protocol and is not a mapping.
type OIDCUserInfoPolicySpec struct {
	Endpoint, Method string
	Claims           []string
}

// OIDCUserInfoPolicy is an immutable optional fill-absent policy. Zero disables
// UserInfo. Present ID-token null/false/empty/value observations cannot be
// replaced; conflicting returned values fail closed. Policy-only claims and
// local JIT/role decisions are not widened by this projection.
type OIDCUserInfoPolicy struct {
	endpoint string
	claims   []string
}

// NewOIDCUserInfoPolicy validates and snapshots the explicit finite selection.
// The leaf/native owner must also validate the installed issuer and mapping.
func NewOIDCUserInfoPolicy(spec OIDCUserInfoPolicySpec) (OIDCUserInfoPolicy, error) {
	endpoint, err := staticOIDCEndpoint(spec.Endpoint)
	if err != nil || spec.Method != http.MethodGet || endpoint.RawQuery != "" || endpoint.ForceQuery || len(spec.Claims) < 1 || len(spec.Claims) > 3 {
		return OIDCUserInfoPolicy{}, ErrInvalidInput
	}
	for i, name := range spec.Claims {
		if !oidcUserInfoClaimName(name) || slices.Contains(spec.Claims[:i], name) {
			return OIDCUserInfoPolicy{}, ErrInvalidInput
		}
	}
	return OIDCUserInfoPolicy{endpoint: spec.Endpoint, claims: slices.Clone(spec.Claims)}, nil
}

func oidcUserInfoClaimName(name string) bool {
	switch name {
	case "sub", "iss", "aud", "azp", "iat", "exp", "nbf", "auth_time", "nonce", "at_hash", "c_hash", "access_token", "refresh_token", "id_token":
		return false
	}
	if len(name) < 1 || len(name) > 128 {
		return false
	}
	for i, c := range []byte(name) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' {
			continue
		}
		if i == 0 || !(c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// Enabled distinguishes explicit selection from the backward-compatible zero.
func (p OIDCUserInfoPolicy) Enabled() bool { return p.endpoint != "" }

// Spec returns detached explicit configuration; zero returns ErrInvalidInput.
func (p OIDCUserInfoPolicy) Spec() (OIDCUserInfoPolicySpec, error) {
	if !p.Enabled() {
		return OIDCUserInfoPolicySpec{}, ErrInvalidInput
	}
	return OIDCUserInfoPolicySpec{Endpoint: p.endpoint, Method: http.MethodGet, Claims: slices.Clone(p.claims)}, nil
}

// Equal compares the original immutable selection, including claim order.
func (p OIDCUserInfoPolicy) Equal(other OIDCUserInfoPolicy) bool {
	return p.endpoint == other.endpoint && slices.Equal(p.claims, other.claims)
}

// Allows names only the configured mapped projection, never protocol claims.
func (p OIDCUserInfoPolicy) Allows(name string) bool {
	return p.Enabled() && slices.Contains(p.claims, name)
}

// ValidateIssuer binds this selected profile to the exact issuer HTTPS origin.
// No alternate URI, query, redirect or runtime discovery may supply authority.
func (p OIDCUserInfoPolicy) ValidateIssuer(issuer string) error {
	if !p.Enabled() {
		return nil
	}
	endpoint, err := staticOIDCEndpoint(p.endpoint)
	trusted, trustedErr := staticOIDCEndpoint(issuer)
	if err != nil || trustedErr != nil || endpoint.Scheme != trusted.Scheme || endpoint.Host != trusted.Host {
		return ErrInvalidInput
	}
	return nil
}

// ValidateMapping prevents UserInfo from becoming a policy-only claim source.
func (p OIDCUserInfoPolicy) ValidateMapping(mapping AttributeMappingSpec) error {
	if !p.Enabled() {
		return nil
	}
	for _, name := range p.claims {
		if name != mapping.EmailClaim && name != mapping.VerifiedEmailClaim && name != mapping.DisplayNameClaim {
			return ErrInvalidInput
		}
	}
	return nil
}

// Format redacts configured endpoints and claim names.
func (OIDCUserInfoPolicy) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.OIDCUserInfoPolicy(redacted)"))
}

// MarshalJSON refuses implicit serialization of trusted configuration.
func (OIDCUserInfoPolicy) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText refuses implicit serialization of trusted configuration.
func (OIDCUserInfoPolicy) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
