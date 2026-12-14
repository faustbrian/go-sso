package postgres

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

func nativeOIDCAuthorizationOptionsProfile() StaticOIDCLoginProfile {
	return StaticOIDCLoginProfile{
		ProviderID: "provider-options", OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Domain: "example.com",
		ClientID: "enterprise-client", ProtocolRedirectURI: "https://app.example.com/sso/callback",
		ProviderVersion: 3, CredentialGeneration: 1, MappingVersion: 1, Scopes: []string{"openid", "email"},
	}
}

func nativeOIDCAuthorizationOptionsState() providerLoginPublicState {
	return providerLoginPublicState{State: strings.Repeat("A", 43), Nonce: strings.Repeat("E", 43), Challenge: strings.Repeat("I", 43)}
}

func TestNativeOIDCAuthorizationOptionsPreserveDefaultURLBytes(t *testing.T) {
	profile := providerLoginProfile{
		configured:            nativeOIDCAuthorizationOptionsProfile(),
		authorizationEndpoint: "https://issuer.example.com/authorize?deployment=company&path=a%2Fb",
	}
	redirect, err := profile.authorizationRedirect(nativeOIDCAuthorizationOptionsState())
	if err != nil {
		t.Fatal("render the unchanged native authorization profile", err)
	}
	const want = "https://issuer.example.com/authorize?client_id=enterprise-client" +
		"&code_challenge=IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII&code_challenge_method=S256" +
		"&deployment=company&nonce=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE&path=a%2Fb" +
		"&redirect_uri=https%3A%2F%2Fapp.example.com%2Fsso%2Fcallback" +
		"&response_mode=query&response_type=code&scope=openid+email&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if redirect.String() != want {
		t.Fatal("zero options changed native URL bytes or dropped configured endpoint parameters")
	}
}

func TestNativeOIDCAuthorizationOptionsRenderOnlyTrustedConfiguredHints(t *testing.T) {
	configured := nativeOIDCAuthorizationOptionsProfile()
	configured.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "consent select_account", LoginHint: "person+hint@example.com"}
	normalized, err := normalizeStaticOIDCLoginProfile(configured)
	if err != nil || normalized.AuthorizationOptions != configured.AuthorizationOptions {
		t.Fatal("the native selection did not preserve validated trusted options", err)
	}
	profile := providerLoginProfile{configured: normalized, authorizationEndpoint: "https://issuer.example.com/authorize?deployment=company&path=a%2Fb"}
	redirect, err := profile.authorizationRedirect(nativeOIDCAuthorizationOptionsState())
	if err != nil {
		t.Fatal("render trusted configured hints", err)
	}
	const want = "https://issuer.example.com/authorize?client_id=enterprise-client" +
		"&code_challenge=IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII&code_challenge_method=S256" +
		"&deployment=company&login_hint=person%2Bhint%40example.com" +
		"&nonce=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE&path=a%2Fb&prompt=consent+select_account" +
		"&redirect_uri=https%3A%2F%2Fapp.example.com%2Fsso%2Fcallback" +
		"&response_mode=query&response_type=code&scope=openid+email&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if redirect.String() != want {
		t.Fatal("configured options changed fixed protocol inputs or unrelated endpoint query bytes")
	}
}

func TestNativeOIDCAuthorizationOptionsCannotBypassConfigurationOrEndpointValidation(t *testing.T) {
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"contradictory prompt": {Prompt: "none login"},
		"control in hint":      {LoginHint: "person\n@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			configured := nativeOIDCAuthorizationOptionsProfile()
			configured.AuthorizationOptions = options
			if _, err := normalizeStaticOIDCLoginProfile(configured); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("native construction accepted invalid authorization options", err)
			}
		})
	}
	configured := nativeOIDCAuthorizationOptionsProfile()
	configured.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "person@example.com"}
	for _, query := range []string{
		"prompt=consent", "%70rompt=consent", "LOGIN_HINT=other", "request_uri=https%3A%2F%2Fother.example.com",
		"response_mode=form_post", "scope=admin", "deployment=one&deployment=two", "deployment=%ZZ",
	} {
		t.Run(query, func(t *testing.T) {
			profile := providerLoginProfile{configured: configured, authorizationEndpoint: "https://issuer.example.com/authorize?" + query}
			if redirect, err := profile.authorizationRedirect(nativeOIDCAuthorizationOptionsState()); err == nil || redirect != (url.URL{}) {
				t.Fatal("configured options admitted a reserved, ambiguous or malformed endpoint query")
			}
		})
	}
	profile := providerLoginProfile{configured: configured, authorizationEndpoint: "https://issuer.example.com/authorize"}
	state := nativeOIDCAuthorizationOptionsState()
	state.Challenge = strings.Repeat("I", 42) + "J"
	if redirect, err := profile.authorizationRedirect(state); err == nil || redirect != (url.URL{}) {
		t.Fatal("configured options bypassed canonical original PKCE validation")
	}
}

func TestNativeOAuth2AuthorizationOptionsPreserveDefaultAndRejectOIDCHints(t *testing.T) {
	configured := StaticOAuth2LoginProfile(nativeOIDCAuthorizationOptionsProfile())
	configured.Scopes = []string{"email"}
	profile := providerOAuth2LoginProfile{configured: configured, authorizationEndpoint: "https://issuer.example.com/authorize"}
	state := nativeOIDCAuthorizationOptionsState()
	state.Nonce = ""
	redirect, err := profile.authorizationRedirect(state)
	if err != nil {
		t.Fatal("render the unchanged native OAuth2 profile", err)
	}
	const want = "https://issuer.example.com/authorize?client_id=enterprise-client" +
		"&code_challenge=IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII&code_challenge_method=S256" +
		"&redirect_uri=https%3A%2F%2Fapp.example.com%2Fsso%2Fcallback" +
		"&response_mode=query&response_type=code&scope=email&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if redirect.String() != want {
		t.Fatal("zero OIDC options changed native OAuth2 authorization bytes")
	}
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"prompt":     {Prompt: "login"},
		"login hint": {LoginHint: "person@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			selected := configured
			selected.AuthorizationOptions = options
			if _, err := normalizeStaticOAuth2LoginProfile(selected); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("OAuth2 accepted OIDC-only trusted authorization options", err)
			}
			profile := providerOAuth2LoginProfile{configured: selected, authorizationEndpoint: "https://issuer.example.com/authorize"}
			if redirect, err := profile.authorizationRedirect(state); err == nil || redirect != (url.URL{}) {
				t.Fatal("OAuth2 rendered OIDC-only authorization options")
			}
		})
	}
}
