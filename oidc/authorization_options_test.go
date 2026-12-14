package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

func authorizationOptionsConfig(t *testing.T) (oidc.Config, sso.ProtocolStartCommand) {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{
		Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute,
		RefreshAfter: time.Minute, FreshFor: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := sso.NewLoginTransaction(sso.LoginTransaction{
		TenantID: "tenant", ID: "AQEBAQEBAQEBAQEBAQEBAQ", ProviderID: "provider", OrganizationID: "org", Protocol: "oidc",
		Callback:  url.URL{Scheme: "https", Host: "identity.example.com", Path: "/sso/callback"},
		ExpiresAt: signinNow.Add(time.Minute), ProviderVersion: 9, MappingVersion: 4,
		RememberPolicy: remember, CommandID: "AgICAgICAgICAgICAgICAg",
	}, 3)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	config := oidc.Config{
		Transaction: tx, CredentialGeneration: 3, Mapping: mapping,
		Profile: oauth.ProviderProfile{
			ID: "provider-transport", Version: 9, Issuer: "https://issuer.example", ClientID: "installed-client",
			AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token",
			RedirectURI: tx.Callback.String(), ClientAuthentication: oauth.ClientSecretPost,
			Scopes: []string{"openid", "email", "profile"}, Algorithms: []string{"ES256"},
			ResponseMode: "query", PKCEMethod: "S256", NonceRequired: true, StateBytes: 32, NonceBytes: 32,
			Timeout: time.Second, ClockSkew: time.Minute, MaxResponseBytes: 65536, MaxTokenBytes: 16384, MaxCodeBytes: 4096,
		},
		Authorization:       oauth.AuthorizationParameters{State: signinState, Nonce: signinNonce, PKCEChallenge: signinChallenge},
		CapabilityExpiresAt: signinNow.Add(40 * time.Second), Clock: &controlledAdapterClock{at: signinNow},
	}
	command := sso.ProtocolStartCommand{Transaction: tx, Provider: sso.Provider{
		ID: tx.ProviderID, OrganizationID: string(tx.OrganizationID), Protocol: tx.Protocol,
		Version: tx.ProviderVersion, MappingVersion: tx.MappingVersion, Enabled: true,
	}}
	return config, command
}

func TestAuthorizationOptionsPreserveOrdinaryStartBytes(t *testing.T) {
	cfg, command := authorizationOptionsConfig(t)
	want, err := oauth.OIDCAuthorization(t.Context(), cfg.Profile, cfg.Authorization)
	if err != nil {
		t.Fatal(err)
	}
	service, err := oidc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Start(t.Context(), command)
	if err != nil || result.Redirect.String() != want.URL() || result.ExpiresAt != cfg.CapabilityExpiresAt {
		t.Fatal("zero options changed the original redirect or cutoff", err)
	}
}

func TestAuthorizationOptionsRenderOnlyTrustedConfiguredHints(t *testing.T) {
	for _, prompt := range []string{"none", "login", "consent select_account login"} {
		t.Run(prompt, func(t *testing.T) {
			cfg, command := authorizationOptionsConfig(t)
			cfg.AuthorizationOptions = oauth.OIDCAuthorizationOptions{
				Prompt: prompt, LoginHint: " exact é+name@example.test &scope=admin#fragment% ",
			}
			service, err := oidc.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.Start(t.Context(), command)
			if err != nil {
				t.Fatal(err)
			}
			want := url.Values{
				"client_id": {cfg.Profile.ClientID}, "redirect_uri": {cfg.Transaction.Callback.String()},
				"response_type": {"code"}, "response_mode": {"query"}, "scope": {"openid email profile"},
				"state": {signinState}, "nonce": {signinNonce}, "code_challenge": {signinChallenge}, "code_challenge_method": {"S256"},
				"prompt": {prompt}, "login_hint": {cfg.AuthorizationOptions.LoginHint},
			}
			if result.Redirect.Scheme != "https" || result.Redirect.Host != "issuer.example" || result.Redirect.Path != "/authorize" || result.Redirect.Fragment != "" || !reflect.DeepEqual(result.Redirect.Query(), want) || result.ExpiresAt != cfg.CapabilityExpiresAt {
				t.Fatal("trusted hints altered a pinned request fact or became query parameters")
			}
			cfg.AuthorizationOptions.Prompt, cfg.AuthorizationOptions.LoginHint = "login", "replacement"
			cfg.Profile.Scopes[1] = "replacement-scope"
			cfg.Authorization.State = strings.Repeat("B", 42) + "A"
			next, err := service.Start(t.Context(), command)
			if err != nil || next.Redirect.String() != result.Redirect.String() {
				t.Fatal("caller configuration mutation changed the snapshotted authorization", err)
			}
		})
	}
}

func TestAuthorizationOptionsRejectInvalidConfigurationAtConstruction(t *testing.T) {
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"conflicting prompt": {Prompt: "none login"}, "unknown prompt": {Prompt: "create"},
		"control hint": {LoginHint: "private-hint\n"}, "invalid UTF-8": {LoginHint: "private-hint\xff"},
		"oversized hint": {LoginHint: strings.Repeat("a", 1025)},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _ := authorizationOptionsConfig(t)
			cfg.AuthorizationOptions = options
			service, err := oidc.New(cfg)
			var classified *oauth.Error
			if service != nil || !errors.As(err, &classified) || classified.Kind() != oauth.InvalidInput || strings.Contains(err.Error(), "private-hint") {
				t.Fatal("invalid trusted options were retained or lost redacted error classification")
			}
		})
	}
}

func TestAuthorizationOptionsRetainOriginalCommandAndCutoff(t *testing.T) {
	cfg, command := authorizationOptionsConfig(t)
	cfg.AuthorizationOptions = oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "configured-hint"}
	service, err := oidc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*sso.ProtocolStartCommand){
		"provider":     func(c *sso.ProtocolStartCommand) { c.Provider.ID = "other" },
		"organization": func(c *sso.ProtocolStartCommand) { c.Provider.OrganizationID = "other" },
		"disabled":     func(c *sso.ProtocolStartCommand) { c.Provider.Enabled = false },
		"version":      func(c *sso.ProtocolStartCommand) { c.Provider.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := command
			change(&changed)
			result, err := service.Start(t.Context(), changed)
			if !errors.Is(err, sso.ErrForbidden) || result.Redirect.String() != "" {
				t.Fatal("configured options bypassed original provider authority")
			}
		})
	}
	changed := command
	changed.Transaction.Callback.Host = "other.example"
	if result, err := service.Start(t.Context(), changed); !errors.Is(err, sso.ErrInvalidInput) || result.Redirect.String() != "" {
		t.Fatal("configured options bypassed the pinned transaction callback")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := service.Start(cancelled, command); !errors.Is(err, context.Canceled) || result.Redirect.String() != "" {
		t.Fatal("configured start lost cancellation or returned a redirect")
	}
	cfg.Clock.(*controlledAdapterClock).at = cfg.CapabilityExpiresAt
	if result, err := service.Start(t.Context(), command); !errors.Is(err, sso.ErrForbidden) || result.Redirect.String() != "" {
		t.Fatal("configured start renewed the original capability cutoff")
	}
}

func TestAuthorizationOptionsRemainRedactedInConfigAndService(t *testing.T) {
	cfg, _ := authorizationOptionsConfig(t)
	cfg.AuthorizationOptions = oauth.OIDCAuthorizationOptions{LoginHint: "private-hint"}
	service, err := oidc.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{cfg, service} {
		if strings.Contains(fmt.Sprintf("%#v", value), "private-hint") {
			t.Fatal("formatting disclosed the configured login hint")
		}
		if raw, err := json.Marshal(value); err == nil || len(raw) != 0 {
			t.Fatal("JSON serialization disclosed configured authorization options")
		}
	}
}
