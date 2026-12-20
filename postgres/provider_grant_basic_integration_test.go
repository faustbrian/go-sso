//go:build integration

package postgres_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func nativeOAuth2JourneyGrantClientMatches(request *http.Request, method oauth.ClientAuthentication, clientID string) bool {
	if request.TLS == nil || request.URL.RawQuery != "" {
		return false
	}
	if method == oauth.ClientSecretBasic {
		client, secret, ok := request.BasicAuth()
		return ok && client == url.QueryEscape(clientID) && secret == url.QueryEscape(strings.Repeat("9", 32)) && !request.PostForm.Has("client_id") && !request.PostForm.Has("client_secret")
	}
	return request.Header.Get("Authorization") == "" && request.PostForm.Get("client_id") == clientID && request.PostForm.Get("client_secret") == strings.Repeat("9", 32)
}

func TestNativeEnterpriseBasicRefreshRevokeAndRetainedOutcomes(t *testing.T) {
	for _, test := range []struct {
		name, mode, outcome string
		lost                bool
	}{
		{"rotate-and-revoke", "basic-restorable-vault-refresh", "rotated", false},
		{"retained-and-revoke", "basic-restorable-vault-refresh-retained", "retained", false},
		{"unknown", "basic-restorable-vault-refresh-unknown", "unknown", false},
		{"rejected", "basic-restorable-vault-refresh-rejected", "rejected", false},
		{"lost-ack", "basic-restorable-vault-refresh", "rotated", true},
	} {
		t.Run(test.name, func(t *testing.T) { testNativeEnterpriseOAuth2Refresh(t, test.mode, test.outcome, test.lost) })
	}
}

func TestNativeEnterpriseBasicRevocationUnknownAndInstalledMethodMismatch(t *testing.T) {
	for _, wrongMethod := range []bool{false, true} {
		name := "unknown"
		if wrongMethod {
			name = "wrong-installed-method"
		}
		t.Run(name, func(t *testing.T) {
			x := newNativeOAuth2JourneyFixture(t, "basic-restorable-vault-revoke-unknown")
			f := x.start.enable.f
			for _, source := range []migrations.Source{ssopg.ProviderGrantFenceMigrationSource{Version: 355}, ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 356}} {
				steps, err := source.Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range steps {
					if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
						t.Fatal(err)
					}
				}
			}
			login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
			if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("issue original Basic linked session/grant", err)
			}
			spec, err := login.Issuance.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			bearer, err := login.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			grant, err := sso.NewTokenVersion(sso.TokenVersionSpec{TenantID: spec.TenantID, OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID, ProviderSubject: nativeOAuth2JourneySubject, CommandID: login.Completion.Binding.CommandID, CredentialGeneration: x.start.profile.CredentialGeneration, Version: 1, Purpose: sso.EnterpriseTokenPurpose})
			if err != nil {
				t.Fatal(err)
			}
			key, err := identity.NewIdempotencyKey([]byte("basic-native-revocation"))
			if err != nil {
				t.Fatal(err)
			}
			request, err := sso.NewRevokeEnterpriseToken(grant, key)
			if err != nil {
				t.Fatal(err)
			}
			if wrongMethod {
				transport := x.transport
				transport.Profile.Profile.ClientAuthentication = oauth.ClientSecretPost
				x.completion, err = ssopg.NewProviderOAuth2LoginCompletionService(x.start.service, x.completionConfig, []ssopg.StaticOAuth2CompletionProfile{transport})
				if err != nil {
					t.Fatal(err)
				}
			}
			cfg := ssopg.ProviderGrantRevocationConfig{Session: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.lookup}}, Endpoints: []ssopg.ProviderGrantRevocationEndpoint{{OrganizationID: x.start.profile.OrganizationID, ProviderID: x.start.profile.ProviderID, URL: "https://provider.example.com/revoke"}}}
			service, err := ssopg.NewProviderGrantRevocationService(x.completion, cfg)
			if err != nil {
				t.Fatal(err)
			}
			browser := ssopg.ProviderGrantRevocationBrowser{Origin: x.start.config.Origin, Session: authentication.NewBearerCredential(bearer), CSRF: login.CSRF}
			result, err := service.Revoke(f.ctx, request, browser)
			if wrongMethod {
				if err == nil || result.LocalErased || result.Completion.Outcome == identity.CommitOutcomeCommitted || x.revokes.Load() != 0 {
					t.Fatal("wrong installed method sent/relabelled the original grant", err)
				}
				return
			}
			if err != nil || result.Completion.Outcome != identity.CommitOutcomeCommitted || result.ProviderOutcome != ssopg.ProviderGrantRevocationUnknown || result.LocalErased || x.revokes.Load() != 1 {
				t.Fatal("unknown Basic revocation lost attributable original custody", err)
			}
			replay, err := service.Revoke(f.ctx, request, browser)
			if err != nil || replay.Completion.Binding != result.Completion.Binding || replay.ProviderOutcome != result.ProviderOutcome || replay.LocalErased || x.revokes.Load() != 1 {
				t.Fatal("unknown Basic revocation retried or erased original grant", err)
			}
			var present bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets WHERE callback_command_id=$1)`, string(login.Completion.Binding.CommandID)).Scan(&present); err != nil || !present {
				t.Fatal("unknown Basic outcome discarded retained encrypted grant", err)
			}
		})
	}
}
