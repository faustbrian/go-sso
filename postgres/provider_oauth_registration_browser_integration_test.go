//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func newOAuthRegistrationBrowserFixture(t *testing.T) (*orgFixture, ssopg.ProviderServiceConfig, ssopg.ProviderRegistrationBrowserConfig, ssopg.ProviderOAuthRegistrationBrowserRequest, ssopg.ProviderRegistrationBrowserRequest) {
	t.Helper()
	f, config, browser, oidc := newProviderRegistrationBrowserFixture(t)
	installProviderUpdates(t, f)
	installProviderProtocolHistory(t, f)
	native := providerOAuthRegistrationRequest(t, browser.OrganizationID)
	request := ssopg.ProviderOAuthRegistrationBrowserRequest{AuthorizationEndpoint: native.AuthorizationEndpoint, TokenEndpoint: native.TokenEndpoint, IdentityEndpoint: native.IdentityEndpoint, RevocationEndpoint: native.RevocationEndpoint, IdentityProofPolicy: native.IdentityProofPolicy, Domains: native.Domains, Mapping: native.Mapping, Key: native.IdempotencyKey}
	return f, config, browser, request, oidc
}

func oauthRegistrationBrowserService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, browser ssopg.ProviderRegistrationBrowserConfig) *ssopg.ProviderOAuthRegistrationBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderOAuthRegistrationBrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

type oauthRegistrationBrowserEffects struct{ keys, commands, providers, effects, audits, events int }

func oauthRegistrationBrowserCounts(t *testing.T, f *orgFixture) oauthRegistrationBrowserEffects {
	t.Helper()
	var counts oauthRegistrationBrowserEffects
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.sso.provider.register-oauth'),(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.register-oauth'),(SELECT count(*) FROM sso_providers.providers WHERE protocol='oauth2'),(SELECT count(*) FROM sso_providers.command_effects e JOIN sso_providers.providers p USING(tenant_id,organization_id,provider_id) WHERE p.protocol='oauth2'),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.register-oauth' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_registered.v1')`).Scan(&counts.keys, &counts.commands, &counts.providers, &counts.effects, &counts.audits, &counts.events); err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestNativeProviderOAuthRegistrationBrowserCommitsSafeOriginalAndExactRestart(t *testing.T) {
	f, config, browser, request, _ := newOAuthRegistrationBrowserFixture(t)
	before := oauthRegistrationBrowserCounts(t, f)
	out, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.OperationID != "identity.sso.provider.register-oauth" || out.Completion.Binding.CommandID == "" || out.Completion.Binding.CorrelationID != string(out.Completion.Binding.CommandID) || out.Provider.ID == "" || out.Provider.Protocol != "oauth2" || out.Provider.Enabled || out.Provider.Version != 1 || out.Provider.MappingVersion != 2 || len(out.Provider.VerifiedDomains) != 0 || out.VerificationRequirementCount != 1 {
		t.Fatal("real browser did not commit safe original static OAuth2 v1", err)
	}
	after := oauthRegistrationBrowserCounts(t, f)
	if after != (oauthRegistrationBrowserEffects{before.keys + 1, before.commands + 1, before.providers + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("OAuth2 browser did not commit exactly one native effect set")
	}
	if replay, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, request); err != nil || !reflect.DeepEqual(replay, out) || oauthRegistrationBrowserCounts(t, f) != after {
		t.Fatal("reconstructed browser lost original OAuth2 receipt or repeated effects", err)
	}
	for _, boundary := range []string{"endpoint", "proof", "domains", "mapping"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := request
			switch boundary {
			case "endpoint":
				candidate.IdentityEndpoint.Path = "/changed-identity"
			case "proof":
				proof, _ := candidate.IdentityProofPolicy.Spec()
				proof.Version++
				candidate.IdentityProofPolicy, err = sso.NewIdentityProofPolicy(proof)
			case "domains":
				candidate.Domains = []string{"other.example.com"}
			case "mapping":
				candidate.Mapping, err = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "stable_id"})
			}
			if err != nil {
				t.Fatal(err)
			}
			if rejected, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, candidate); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOauthResult{}) || oauthRegistrationBrowserCounts(t, f) != after {
				t.Fatal("changed OAuth2 configuration reused the retained browser intent", err)
			}
		})
	}
}

func TestNativeProviderOAuthRegistrationBrowserRequiresCurrentOriginalCustodyOnFirstAndReplay(t *testing.T) {
	f, config, browser, request, _ := newOAuthRegistrationBrowserFixture(t)
	before := oauthRegistrationBrowserCounts(t, f)
	denied := browser
	denied.CSRF = session.CSRFToken{}
	if out, err := oauthRegistrationBrowserService(t, f, config, denied).ProviderRegisterOauth(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderRegisterOauthResult{}) || oauthRegistrationBrowserCounts(t, f) != before {
		t.Fatal("missing original CSRF admitted OAuth2 effects", err)
	}
	out, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, request)
	if err != nil || out.Provider.ID == "" {
		t.Fatal(err)
	}
	after := oauthRegistrationBrowserCounts(t, f)
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := providerUpdateBrowserCSRF(f.ctx, f, browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if replay, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(replay, sso.ProviderRegisterOauthResult{}) {
		t.Fatal("withdrawn original CSRF disclosed retained OAuth2 registration", err)
	}
	browser.CSRF = currentToken
	if replay, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, request); err != nil || !reflect.DeepEqual(replay, out) {
		t.Fatal("current original session failed exact OAuth2 recovery", err)
	}
	browser.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
		evidence, err := providerRegistrationBrowserOwner(ctx, dc, epoch)
		evidence.Decision.Outcome = authorization.Deny
		return evidence, err
	})
	for _, key := range []identity.IdempotencyKey{request.Key, enterpriseOAuthBrowserKey(t, "after-policy-withdrawal")} {
		candidate := request
		candidate.Key = key
		if rejected, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, candidate); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOauthResult{}) || oauthRegistrationBrowserCounts(t, f) != after {
			t.Fatal("withdrawn current org:sso-write disclosed or created OAuth2 registration", err)
		}
	}
}

func TestNativeProviderOAuthRegistrationBrowserAndOIDCShareNoProtocolReceipt(t *testing.T) {
	for _, firstProtocol := range []string{"oidc", "oauth2"} {
		t.Run(firstProtocol, func(t *testing.T) {
			f, config, browser, oauth, oidc := newOAuthRegistrationBrowserFixture(t)
			oauth.Key = oidc.Key
			var oidcOut sso.ProviderRegisterOidcResult
			var oauthOut sso.ProviderRegisterOauthResult
			registerOIDC := func() {
				var err error
				oidcOut, err = providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, oidc)
				if err != nil || oidcOut.Provider.Protocol != "oidc" || oidcOut.Provider.Enabled || oidcOut.Provider.Version != 1 {
					t.Fatal("reciprocal browser path lost original static OIDC protocol", err)
				}
			}
			registerOAuth := func() {
				var err error
				oauthOut, err = oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, oauth)
				if err != nil || oauthOut.Provider.Protocol != "oauth2" || oauthOut.Provider.Enabled || oauthOut.Provider.Version != 1 {
					t.Fatal("browser OAuth2 path recovered another protocol's projection", err)
				}
			}
			if firstProtocol == "oidc" {
				registerOIDC()
				registerOAuth()
			} else {
				registerOAuth()
				registerOIDC()
			}
			if oidcOut.Provider.ID == oauthOut.Provider.ID || oidcOut.Completion.Binding.CommandID == oauthOut.Completion.Binding.CommandID {
				t.Fatal("distinct canonical protocol operations shared a command or provider")
			}
			for _, stored := range []struct{ id, protocol string }{{oidcOut.Provider.ID, "oidc"}, {oauthOut.Provider.ID, "oauth2"}} {
				var protocol string
				var enabled bool
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT protocol,enabled FROM sso_providers.providers WHERE provider_id=$1`, stored.id).Scan(&protocol, &enabled); err != nil || protocol != stored.protocol || enabled {
					t.Fatal("native SQL protocol differs from original browser command", err)
				}
			}
			if replay, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, oidc); err != nil || !reflect.DeepEqual(replay, oidcOut) {
				t.Fatal("OIDC exact-key restart was reinterpreted after OAuth2 registration", err)
			}
			if replay, err := oauthRegistrationBrowserService(t, f, config, browser).ProviderRegisterOauth(f.ctx, oauth); err != nil || !reflect.DeepEqual(replay, oauthOut) {
				t.Fatal("OAuth2 exact-key restart returned another protocol receipt", err)
			}
		})
	}
}

func enterpriseOAuthBrowserKey(t *testing.T, value string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return key
}
