package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

// A typed nil standard transport cannot be cloned, so UserInfo refuses it.
func TestUserInfoRefusesATypedNilTransport(t *testing.T) {
	if observations, err := userInfoService(t, (*http.Transport)(nil)).fetchUserInfo(t.Context(), oauth.ExchangeResult{}); !errors.Is(err, sso.ErrInvalidInput) || observations != nil {
		t.Fatal("a typed nil transport was used", err)
	}
}

// UserInfo decoding refuses a non-object document before reading any member,
// a document without the subject, and a scalar of the wrong type for its
// mapped role.
func TestUserInfoDecodeRefusesShapeFaults(t *testing.T) {
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email", "email_verified"}})
	if err != nil {
		t.Fatal(err)
	}
	service := &Service{cfg: Config{UserInfo: policy}, mapping: sso.AttributeMappingSpec{SubjectClaim: "sub", EmailClaim: "email", VerifiedEmailClaim: "email_verified"}}
	if observations, err := service.decodeUserInfo([]byte(`{"sub":"subject","email":"person@example.com","email_verified":true}`), "subject"); err != nil || len(observations) != 2 {
		t.Fatal("a well-typed document was refused", err)
	}
	for name, document := range map[string]string{
		// An array whose members look like a mismatched subject must fail as
		// a shape fault, not reach the subject comparison.
		"array":                 `["sub","other"]`,
		"no subject":            `{"email":"person@example.com"}`,
		"string verification":   `{"sub":"subject","email_verified":"true"}`,
		"boolean email address": `{"sub":"subject","email":true}`,
	} {
		if observations, err := service.decodeUserInfo([]byte(document), "subject"); !errors.Is(err, sso.ErrInvalidInput) || observations != nil {
			t.Fatal(name, "was not refused as invalid input", err)
		}
	}
}

// Claim names accept the ends of each letter range in the first position, and
// a mapping refuses a repeated or a protocol claim name.
func TestClaimNameBoundaries(t *testing.T) {
	for _, name := range []string{"A", "Z", "a", "z", "_"} {
		if !validClaimName(name) {
			t.Fatalf("%q was refused", name)
		}
	}
	for name, mapping := range map[string]sso.AttributeMappingSpec{
		"repeated": {SubjectClaim: "sub", EmailClaim: "email", DisplayNameClaim: "email"},
		"protocol": {SubjectClaim: "sub", DisplayNameClaim: "nonce"},
	} {
		if names, err := selectedClaims(mapping); !errors.Is(err, sso.ErrInvalidInput) || names != nil {
			t.Fatal("a", name, "claim name was selected", err)
		}
	}
}

// An RP logout URI of exactly 2048 bytes is accepted. One that does not
// survive parsing unchanged, or does not parse, is refused.
func TestRPLogoutURIBounds(t *testing.T) {
	prefix := "https://rp.example.com/"
	if _, ok := rpLogoutURI(prefix + strings.Repeat("p", 2048-len(prefix))); !ok {
		t.Fatal("a 2048-byte URI was refused")
	}
	for _, raw := range []string{"HTTPS://rp.example.com/callback", "https://[rp.example.com/callback"} {
		if _, ok := rpLogoutURI(raw); ok {
			t.Fatalf("%q was accepted", raw)
		}
	}
}

// Visible RP logout text accepts the printable range's ends and its exact
// length limit.
func TestRPLogoutVisibleBounds(t *testing.T) {
	for _, value := range []string{"!", "~", strings.Repeat("a", 128)} {
		if !rpLogoutVisible(value, 128) {
			t.Fatalf("%q was refused", value)
		}
	}
}

// The callback state must be the canonical encoding: a final character with
// nonzero padding bits is refused. A description of exactly 1024 bytes is
// accepted beside an error.
func TestRPLogoutCallbackStateAndDescriptionBounds(t *testing.T) {
	canonical := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\x01", rpLogoutStateSize)))
	if _, err := ParseRPLogoutCallback("state=" + canonical); err != nil {
		t.Fatal("the canonical state was refused", err)
	}
	padded := canonical[:len(canonical)-1] + "B"
	if _, err := ParseRPLogoutCallback("state=" + padded); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a state with nonzero padding bits was accepted", err)
	}
	// Base64 decoding skips line breaks, so 42 characters and an escaped LF
	// pass the 43-character check yet decode to only 31 bytes.
	short := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\x01", rpLogoutStateSize-1)))
	if _, err := ParseRPLogoutCallback("state=" + short + "%0A"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a state decoding to 31 bytes was accepted", err)
	}
	if _, err := ParseRPLogoutCallback("state=" + canonical + "&error=access_denied&error_description=" + strings.Repeat("d", 1024)); err != nil {
		t.Fatal("a 1024-byte description was refused", err)
	}
}

// Registration metadata accepts an extension nested exactly to the depth
// bound and refuses one level more.
func TestRegistrationMetadataDepthBound(t *testing.T) {
	document := func(levels int) []byte {
		return []byte(strings.TrimSuffix(registrationDocument, "}") + `,"nested":` + strings.Repeat("[", levels) + strings.Repeat("]", levels) + "}")
	}
	// The top-level object is depth 0 and its member values depth 1.
	if _, err := decodeRegistrationMetadata(document(maximumRegistrationMetadataDepth), registrationIssuer); err != nil {
		t.Fatal("an extension at the depth bound was refused", err)
	}
	if _, err := decodeRegistrationMetadata(document(maximumRegistrationMetadataDepth+1), registrationIssuer); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an extension past the depth bound was accepted", err)
	}
}

// A metadata response declaring exactly the maximum size is read.
func TestRegistrationMetadataFetchAcceptsTheDeclaredSizeBound(t *testing.T) {
	padded := registrationDocument + strings.Repeat(" ", maximumRegistrationMetadataBytes-len(registrationDocument))
	client := registrationFixtureClient(t, func(*http.Request) (*http.Response, error) { return registrationFixtureResponse(padded), nil })
	if _, err := fetchRegistrationMetadata(t.Context(), client, registrationIssuer, registrationSource); err != nil {
		t.Fatal("a response of exactly the size bound was refused", err)
	}
}

// The RP logout redirect and outcome refuse a nil context and a zero profile,
// each on its own.
func TestRPLogoutRefusesNilContextAndZeroProfile(t *testing.T) {
	profile, err := NewRPLogoutProfile(RPLogoutProfileConfig{
		Issuer: "https://issuer.example.com", ClientID: "client",
		EndSessionEndpoint: "https://issuer.example.com/logout", CallbackURI: "https://rp.example.com/logout/callback",
	})
	if err != nil {
		t.Fatal(err)
	}
	state := NewRPLogoutState([32]byte{1})
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := profile.Redirect(nil, state); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context rendered a redirect", err)
	}
	if _, err := (RPLogoutProfile{}).Redirect(t.Context(), state); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero profile rendered a redirect", err)
	}
	callback := RPLogoutCallback{state: state}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := callback.OutcomeFor(nil, profile, state, "https://rp.example.com/logout/callback"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context classified an outcome", err)
	}
	if _, err := callback.OutcomeFor(context.Background(), RPLogoutProfile{}, state, ""); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero profile classified an outcome", err)
	}
}
