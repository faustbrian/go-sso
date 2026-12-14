package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestNativeOIDCAuthorizationOptionsDigestPreservesLegacyBytesAndBindsHints(t *testing.T) {
	profile := nativeOIDCAuthorizationOptionsProfile()
	legacy, err := json.Marshal([]StaticOIDCLoginProfile{profile})
	if err != nil {
		t.Fatal(err)
	}
	zero, err := json.Marshal(providerLoginProfileDigestInputs([]StaticOIDCLoginProfile{profile}))
	if err != nil || !bytes.Equal(zero, legacy) {
		t.Fatal("zero options changed the original profile digest projection", err)
	}
	profile.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "private-hint"}
	first, err := json.Marshal(providerLoginProfileDigestInputs([]StaticOIDCLoginProfile{profile}))
	if err != nil || bytes.Equal(first, zero) {
		t.Fatal("configured options were omitted from the existing digest input", err)
	}
	profile.AuthorizationOptions.LoginHint = "other-hint"
	next, err := json.Marshal(providerLoginProfileDigestInputs([]StaticOIDCLoginProfile{profile}))
	if err != nil || bytes.Equal(first, next) {
		t.Fatal("the digest did not bind the exact configured login hint", err)
	}
	profile.AuthorizationOptions.Prompt = "consent"
	last, err := json.Marshal(providerLoginProfileDigestInputs([]StaticOIDCLoginProfile{profile}))
	if err != nil || bytes.Equal(next, last) {
		t.Fatal("the digest did not bind the exact configured prompt", err)
	}
	public, err := json.Marshal(profile)
	if err != nil || bytes.Contains(public, []byte("other-hint")) || bytes.Contains(public, []byte("AuthorizationOptions")) || strings.Contains(fmt.Sprintf("%#v", profile), "other-hint") {
		t.Fatal("the public typed profile exposed configured options", err)
	}
}

func TestNativeOIDCAuthorizationOptionsRetainExactOriginalSelection(t *testing.T) {
	profile := nativeOIDCAuthorizationOptionsProfile()
	profile.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "private-hint"}
	key := providerLoginProfileKey{profile.OrganizationID, profile.ProviderID}
	phase := providerLoginPhase{service: &ProviderLoginService{profiles: map[providerLoginProfileKey]StaticOIDCLoginProfile{key: profile}}}
	input := providerLoginStartInput{
		ProviderID: profile.ProviderID, ProviderVersion: profile.ProviderVersion, Generation: profile.CredentialGeneration,
		Proof:          organization.DomainProofKey{OrganizationID: profile.OrganizationID, Domain: profile.Domain},
		MappingVersion: profile.MappingVersion, ClientID: profile.ClientID, ProtocolRedirectURI: profile.ProtocolRedirectURI,
		Issuer: "https://issuer.example.com", AuthorizationEndpoint: "https://issuer.example.com/authorize",
		AuthorizationPrompt: profile.AuthorizationOptions.Prompt, AuthorizationLoginHint: profile.AuthorizationOptions.LoginHint,
	}
	route := sso.DomainRouteBinding{ProviderID: input.ProviderID, ProviderVersion: input.ProviderVersion, CredentialGeneration: input.Generation,
		PolicyVersion: input.RoutePolicy, Proof: sso.DomainProofCheckpoint{Key: input.Proof}}
	selected := providerLoginProfile{configured: profile, issuer: input.Issuer, authorizationEndpoint: input.AuthorizationEndpoint}
	if !phase.matchesConfiguredStart(input) || !input.matchesSelectedRoute(route, selected) {
		t.Fatal("original configured options did not match their retained selection")
	}
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"zero": {}, "prompt": {Prompt: "consent", LoginHint: "private-hint"}, "hint": {Prompt: "login", LoginHint: "other-hint"},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			changed.AuthorizationPrompt, changed.AuthorizationLoginHint = options.Prompt, options.LoginHint
			if phase.matchesConfiguredStart(changed) || changed.matchesSelectedRoute(route, selected) {
				t.Fatal("a different prompt or hint matched the retained original selection")
			}
		})
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var restored providerLoginStartInput
	if err := json.Unmarshal(encoded, &restored); err != nil || restored.authorizationOptions() != profile.AuthorizationOptions || !phase.matchesConfiguredStart(restored) {
		t.Fatal("the existing encrypted-input projection lost original options", err)
	}
	zero, err := json.Marshal(providerLoginStartInput{})
	if err != nil || bytes.Contains(zero, []byte("AuthorizationPrompt")) || bytes.Contains(zero, []byte("AuthorizationLoginHint")) {
		t.Fatal("zero options added fields to legacy retained-input bytes", err)
	}
}

func nativeOIDCAuthorizationOptionsTransaction(t *testing.T) (sso.LoginTransaction, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession,
		AbsoluteTTL: time.Hour, IdleTTL: 20 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := sso.NewLoginTransaction(sso.LoginTransaction{
		TenantID: "tenant", ID: "AQEBAQEBAQEBAQEBAQEBAQ", ProviderID: "provider", OrganizationID: "org", Protocol: "oidc",
		Callback: url.URL{Scheme: "https", Host: "app.example.com", Path: "/sso/callback"}, ExpiresAt: now.Add(time.Minute),
		ProviderVersion: 3, MappingVersion: 1, RememberPolicy: remember, CommandID: "AgICAgICAgICAgICAgICAg",
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return tx, now
}

func TestNativeOIDCAuthorizationOptionsAdapterAllowsOnlyExactSingletonQueryValues(t *testing.T) {
	tx, now := nativeOIDCAuthorizationOptionsTransaction(t)
	profile := nativeOIDCAuthorizationOptionsProfile()
	profile.ProtocolRedirectURI = tx.Callback.String()
	profile.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "private-hint"}
	wire := providerLoginProfile{configured: profile, authorizationEndpoint: "https://issuer.example.com/authorize"}
	expected, err := wire.authorizationRedirect(nativeOIDCAuthorizationOptionsState())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(expected.RawQuery, "&")
	slices.Reverse(parts)
	reordered := expected
	reordered.RawQuery = strings.Join(parts, "&")
	result := sso.ProtocolStartResult{Redirect: reordered, ExpiresAt: tx.ExpiresAt}
	if err := validateOIDCAdapterStartRedirectWithOptions(result, expected, tx, now, profile.AuthorizationOptions); err != nil {
		t.Fatal("same singleton query values with different ordering were rejected", err)
	}
	if err := validateOIDCAdapterStartRedirectWithOptions(result, expected, tx, now, oauth.OIDCAuthorizationOptions{}); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("zero options weakened the existing literal URL comparator")
	}
	for name, change := range map[string]func(*sso.ProtocolStartResult){
		"duplicate": func(r *sso.ProtocolStartResult) { r.Redirect.RawQuery += "&prompt=login" },
		"malformed": func(r *sso.ProtocolStartResult) { r.Redirect.RawQuery += "&extra=%ZZ" },
		"extra":     func(r *sso.ProtocolStartResult) { r.Redirect.RawQuery += "&extra=value" },
		"bound":     func(r *sso.ProtocolStartResult) { r.Redirect.RawQuery += "&extra=" + strings.Repeat("a", 8192) },
		"host":      func(r *sso.ProtocolStartResult) { r.Redirect.Host = "other.example.com" },
		"expiry":    func(r *sso.ProtocolStartResult) { r.ExpiresAt = r.ExpiresAt.Add(-time.Second) },
		"missing hint": func(r *sso.ProtocolStartResult) {
			q := r.Redirect.Query()
			q.Del("login_hint")
			r.Redirect.RawQuery = q.Encode()
		},
		"scope": func(r *sso.ProtocolStartResult) {
			q := r.Redirect.Query()
			q.Set("scope", "openid admin")
			r.Redirect.RawQuery = q.Encode()
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := result
			change(&changed)
			if err := validateOIDCAdapterStartRedirectWithOptions(changed, expected, tx, now, profile.AuthorizationOptions); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("configured options admitted a changed or ambiguous adapter redirect")
			}
		})
	}
}
