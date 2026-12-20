package saml

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// WithAuthenticationContext returns an independent profile requiring the exact
// signed AuthnContextClassRef selected by the caller. The reference must be an
// absolute URI of at most 2048 bytes, without whitespace or control characters.
// No URI normalization, strength ordering, factor or freshness inference occurs.
// An empty reference or zero profile returns ErrInvalidInput. The original
// profile is unchanged; an unselected profile retains its existing behavior.
func (p POSTResponseProfile) WithAuthenticationContext(classRef string) (POSTResponseProfile, error) {
	if len(p.signing) == 0 || ValidateAuthenticationContextClassRef(classRef) != nil {
		return POSTResponseProfile{}, ErrInvalidInput
	}
	p.authenticationContext = classRef
	return p, nil
}

// ValidateAuthenticationContextClassRef checks the exact bounded absolute URI
// accepted by WithAuthenticationContext. It does not normalize the URI, infer
// strength, select a provider or authenticate an observation. Empty is invalid;
// an owner may separately use empty configuration to leave policy unselected.
func ValidateAuthenticationContextClassRef(classRef string) error {
	if len(classRef) == 0 || len(classRef) > maximumEndpointBytes || !utf8.ValidString(classRef) ||
		strings.ContainsFunc(classRef, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ErrInvalidInput
	}
	if _, err := url.PathUnescape(classRef); err != nil {
		return ErrInvalidInput
	}
	parsed, err := url.Parse(classRef)
	if err != nil || !parsed.IsAbs() {
		return ErrInvalidInput
	}
	return nil
}

// WithAuthenticationContext selects the same exact signed class-reference
// policy as the SP profile without enabling unsolicited login, changing its
// route, inventing request correlation or extending its acceptance window.
func (p IDPInitiatedPOSTResponseProfile) WithAuthenticationContext(classRef string) (IDPInitiatedPOSTResponseProfile, error) {
	verifier, err := p.verifier.WithAuthenticationContext(classRef)
	if err != nil {
		return IDPInitiatedPOSTResponseProfile{}, err
	}
	p.verifier = verifier
	return p, nil
}

// AuthenticationContextClassRef returns the byte-exact signed class reference
// from the accepted Assertion's AuthnStatement (SAML Core §2.7.2.2). This is an
// authenticated observation, not a local factor, authentication-strength or
// freshness grant. A zero or denied result returns no reference and ErrInvalidInput.
func (v VerifiedPOSTResponse) AuthenticationContextClassRef() (string, error) {
	return v.verified.authenticationContextClassRef()
}

// AuthenticationContextClassRef returns the exact signed class reference from
// the unsolicited Assertion, with the same observation-only semantics as the
// SP result. It supplies neither browser confirmation nor a replay reservation.
func (v VerifiedIDPInitiatedPOSTResponse) AuthenticationContextClassRef() (string, error) {
	return v.verified.authenticationContextClassRef()
}

func (v verifiedPOSTResponseData) authenticationContextClassRef() (string, error) {
	if v.evidence.AssertionID == "" || v.authenticationContext == "" {
		return "", ErrInvalidInput
	}
	return v.authenticationContext, nil
}
