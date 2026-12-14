//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerCredentialsBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error)

func (f providerCredentialsBrowserPolicyFunc) ObserveProviderCredentialsAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func providerCredentialsBrowserOwner(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
	decision, err := (fixturePolicy{}).Decide(ctx, dc)
	if dc.Request.Action != "org:sso-credentials" {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderCredentialsAuthorizationEvidence{Context: dc.Clone(), Decision: decision, ActorAuthorizationVersion: epoch, ValidUntil: dc.Request.Environment.Time.Add(20 * time.Second)}, err
}

func newProviderCredentialsBrowserFixture(t *testing.T) (*orgFixture, *ssopg.ProviderService, ssopg.ProviderServiceConfig, ssopg.ProviderCredentialsBrowserConfig, ssopg.ProviderCredentialsBrowserRequest) {
	t.Helper()
	f, base, config := newProviderFixtureWithUpdates(t, false, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	created, err := base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://browser-credentials.example.com", "browser-credential-registration"))
	if err != nil {
		t.Fatal("register disabled static OIDC provider", err)
	}
	installProviderCredentials(t, f)
	base, err = base.ForOrganization(created.Provider.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	first := nativeCredentialRequest(t, f, config, created.Provider.ID, 1, 1)
	if out, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx, first); err != nil || !out.Active || out.Version != 2 {
		t.Fatal("initialize original credential using unchanged native bearer owner", err)
	}
	key, err := session.NewCSRFKey(1, []byte("provider-credential-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal("select original cookie session custody", err)
	}
	browser := ssopg.ProviderCredentialsBrowserConfig{TenantID: "org-test-basic", OrganizationID: created.Provider.OrganizationID, Network: "127.0.0.1",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Authority: providerCredentialsBrowserPolicyFunc(providerCredentialsBrowserOwner), IngressKeyID: config.KeyReference, MaximumReferenceLifetime: time.Minute}
	native := nativeCredentialRequest(t, f, config, created.Provider.ID, 2, 2)
	originalKey, err := identity.NewIdempotencyKey([]byte("browser-credential-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.ProviderCredentialsBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: native.ExpectedVersion, CredentialReference: native.CredentialReference, OverlapPolicy: native.OverlapPolicy, Key: originalKey}
	return f, base, config, browser, request
}

func providerCredentialsBrowserService(t *testing.T, f *orgFixture, c ssopg.ProviderServiceConfig, b ssopg.ProviderCredentialsBrowserConfig) *ssopg.ProviderCredentialsBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderCredentialsBrowserService(f.pool, c, b)
	if err != nil {
		t.Fatal("select original browser credential authority", err)
	}
	return service
}

type providerCredentialsBrowserEffects struct{ keys, commands, effects, audits, events int }

func providerCredentialsBrowserCounts(t *testing.T, f *orgFixture) providerCredentialsBrowserEffects {
	t.Helper()
	var counts providerCredentialsBrowserEffects
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.credentials-rotate'),(SELECT count(*) FROM sso_providers.credential_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.credentials-rotate' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_credentials_rotated.v1')`).Scan(&counts.keys, &counts.commands, &counts.effects, &counts.audits, &counts.events)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestNativeProviderCredentialsBrowserRotatesAndRecoversExactOriginalKey(t *testing.T) {
	f, _, config, browser, request := newProviderCredentialsBrowserFixture(t)
	before := providerCredentialsBrowserCounts(t, f)
	out, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !out.Active || out.Version != 3 || out.ProviderID != request.ProviderID || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" || out.Completion.Binding.CorrelationID != string(out.Completion.Binding.CommandID) {
		t.Fatal("original browser did not rotate exact disabled credential successor", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after != (providerCredentialsBrowserEffects{before.keys + 1, before.commands + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("browser rotation did not retain exactly one native effect set")
	}
	var version, generation string
	var enabled bool
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT p.metadata_version::text,p.enabled,c.generation::text FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, request.ProviderID).Scan(&version, &enabled, &generation); err != nil || version != "3" || enabled || generation != "2" {
		t.Fatal("browser rotation changed provider activation or lost credential generation", err)
	}
	replay, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !reflect.DeepEqual(out, replay) {
		t.Fatal("restarted browser owner lost original command and response", err)
	}
	denied := browser
	denied.CSRF = session.CSRFToken{}
	if rejected, err := providerCredentialsBrowserService(t, f, config, denied).ProviderCredentialsRotate(f.ctx, request); err == nil || rejected.Active || rejected.Completion.Binding.CommandID != "" {
		t.Fatal("original key recovered success without current original browser custody", err)
	}
	denied = browser
	denied.Authority = credentialPolicyOwner{policy: fixturePolicy{}, until: time.Now().UTC().Add(-time.Minute)}
	if rejected, err := providerCredentialsBrowserService(t, f, config, denied).ProviderCredentialsRotate(f.ctx, request); err == nil || rejected.Active || rejected.Completion.Binding.CommandID != "" {
		t.Fatal("original key recovered success without fresh credentials policy", err)
	}
	changed := request
	changed.ExpectedVersion++
	if rejected, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, changed); err == nil || rejected.Active {
		t.Fatal("different browser credential intent acquired original success", err)
	}
	changed = request
	native := nativeCredentialRequest(t, f, config, request.ProviderID, 2, 2)
	changed.CredentialReference = native.CredentialReference
	if rejected, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || rejected.Active {
		t.Fatal("different opaque ingress reused original key", err)
	}
	if providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("browser recovery or conflict repeated actual rotation effects")
	}
}

func TestNativeProviderCredentialsBrowserRequiresCurrentOriginalCustody(t *testing.T) {
	f, base, config, browser, request := newProviderCredentialsBrowserFixture(t)
	before := providerCredentialsBrowserCounts(t, f)
	for _, boundary := range []string{"missing-csrf", "wrong-csrf", "organization", "tenant", "denied", "expired-policy", "epoch", "context"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			switch boundary {
			case "missing-csrf":
				candidate.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				candidate.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "organization":
				candidate.OrganizationID = "other-organization"
			case "tenant":
				candidate.TenantID = "other-tenant"
			default:
				candidate.Authority = providerCredentialsBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
					e, err := browser.Authority.ObserveProviderCredentialsAuthorization(ctx, dc, epoch)
					switch boundary {
					case "denied":
						e.Decision.Outcome = authorization.Deny
					case "expired-policy":
						e.ValidUntil = dc.Request.Environment.Time
					case "epoch":
						e.ActorAuthorizationVersion++
					case "context":
						e.Context.Request.Resource.ID = "other-organization"
					}
					return e, err
				})
			}
			if rejected, err := providerCredentialsBrowserService(t, f, config, candidate).ProviderCredentialsRotate(f.ctx, request); err == nil || rejected.Active {
				t.Fatal("unconfirmed original browser custody admitted credential rotation", err)
			}
		})
	}
	direct := nativeCredentialRequest(t, f, config, request.ProviderID, 2, 2)
	if out, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx, direct); err == nil || out.Active {
		t.Fatal("legacy bearer owner accepted browser cookie session as ambient fallback", err)
	}
	if providerCredentialsBrowserCounts(t, f) != before {
		t.Fatal("denied custody retained credential rotation effects")
	}
}

func TestNativeProviderCredentialsBrowserFencesChangedPrimarySession(t *testing.T) {
	f, _, config, browser, request := newProviderCredentialsBrowserFixture(t)
	before := providerCredentialsBrowserCounts(t, f)
	original := browser.Authority
	var once sync.Once
	browser.Authority = providerCredentialsBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
		e, err := original.ObserveProviderCredentialsAuthorization(ctx, dc, epoch)
		if err != nil {
			return e, err
		}
		once.Do(func() {
			token, tokenErr := session.NewCSRFToken()
			err = tokenErr
			if err == nil {
				err = providerUpdateBrowserCSRF(ctx, f, browser.CSRFKeys[0], token)
			}
		})
		return e, err
	})
	if out, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request); err == nil || out.Active {
		t.Fatal("changed complete original session passed native credential Work fence", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after.effects != before.effects || after.audits != before.audits || after.events != before.events {
		t.Fatal("withdrawn original session retained successful rotation effects")
	}
}

func TestNativeProviderCredentialsBrowserLostCommitRecoversWithoutRepeatingEffect(t *testing.T) {
	f, _, config, browser, request := newProviderCredentialsBrowserFixture(t)
	before := providerCredentialsBrowserCounts(t, f)
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.credentials")
	service, err := ssopg.NewProviderCredentialsBrowserService(pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderCredentialsRotate(f.ctx, request)
	if !fault.lost.Load() || err == nil || out.Active || !out.ReconciliationRequired || out.Completion.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("lost browser rotation commit disclosed success", err)
	}
	recovered, err := providerCredentialsBrowserService(t, f, config, browser).ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !recovered.Active || recovered.Version != 3 || recovered.Completion.Binding != out.Completion.Binding {
		t.Fatal("same browser key failed exact original unknown recovery", err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after != (providerCredentialsBrowserEffects{before.keys + 1, before.commands + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("browser unknown recovery repeated actual effects")
	}
}
