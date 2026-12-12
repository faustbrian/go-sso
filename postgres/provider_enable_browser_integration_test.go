//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerEnableBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderEnableAuthorizationEvidence, error)

func (f providerEnableBrowserPolicyFunc) ObserveProviderEnableAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func newProviderEnableBrowserFixture(t *testing.T) (providerEnableFixture, ssopg.ProviderEnableBrowserConfig) {
	t.Helper()
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	key, err := session.NewCSRFKey(1, []byte("provider-enable-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, key, token); err != nil {
		t.Fatal("select original cookie session custody", err)
	}
	browser := ssopg.ProviderEnableBrowserConfig{
		TenantID: x.proof.TenantID, OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
		Cookie: x.f.auth(string(x.proof.TenantID), "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key}, Authority: enablePolicy{},
	}
	return x, browser
}

func providerEnableBrowserService(t *testing.T, x providerEnableFixture, b ssopg.ProviderEnableBrowserConfig) *ssopg.ProviderEnableBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderEnableBrowserService(x.f.pool, x.config, b)
	if err != nil {
		t.Fatal("select original browser enablement authority", err)
	}
	return service
}

func providerEnableBrowserRequest(x providerEnableFixture) ssopg.ProviderEnableBrowserRequest {
	return ssopg.ProviderEnableBrowserRequest{ProviderID: x.request.ProviderID, ExpectedVersion: x.request.ExpectedVersion, Domain: x.proof.Domain, Key: x.request.IdempotencyKey}
}

type providerEnableBrowserEffects struct{ keys, commands, audits, events int }

func providerEnableBrowserEffectCounts(t *testing.T, x providerEnableFixture) providerEnableBrowserEffects {
	t.Helper()
	var counts providerEnableBrowserEffects
	err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.enable'),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.enable' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_enabled.v1')`).Scan(&counts.keys, &counts.commands, &counts.audits, &counts.events)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestNativeProviderEnableBrowserRetainsOriginalCheckpointsAndCommand(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	service := providerEnableBrowserService(t, x, browser)
	request := providerEnableBrowserRequest(x)
	before := providerEnableBrowserEffectCounts(t, x)
	out, err := service.ProviderEnable(x.f.ctx, request)
	if err != nil || !out.Provider.Enabled || out.Provider.Protocol != "oidc" || out.Provider.Version != 3 || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" {
		t.Fatal("original browser did not enable exact ready OIDC predecessor", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("browser enablement did not use one native keyed effect set")
	}
	replay, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, out) {
		t.Fatal("browser restart did not recover original checkpoints, command and receipt", err)
	}
	changed := request
	changed.Domain = "another.example.com"
	if rejected, err := service.ProviderEnable(x.f.ctx, changed); !errors.Is(err, sso.ErrConflict) || rejected.Provider.ID != "" {
		t.Fatal("changed readiness intent recovered original browser result", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("browser retry or checkpoint observation repeated enablement effects")
	}
	proof, err := x.config.Organizations.GetDomainProof(x.f.ctx, organization.DomainProofKey(x.proof))
	if err != nil || proof != x.proof {
		t.Fatal("browser enablement changed organization-owned proof", err)
	}
	revokeEnableTestProof(t, x)
	if historical, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request); err != nil || !reflect.DeepEqual(historical, out) {
		t.Fatal("browser retry replaced original checkpoint with a current revoked observation", err)
	}
}

func TestNativeProviderEnableBrowserRequiresCurrentReadinessBeforeFirstPreparation(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	service := providerEnableBrowserService(t, x, browser)
	request := providerEnableBrowserRequest(x)
	missingKey := request
	missingKey.Key = identity.IdempotencyKey{}
	if out, err := service.ProviderEnable(x.f.ctx, missingKey); !errors.Is(err, sso.ErrInvalidInput) || out.Provider.ID != "" {
		t.Fatal("browser enablement accepted a missing required key", err)
	}
	wrongDomain := request
	wrongDomain.Domain = "other.example.com"
	if out, err := service.ProviderEnable(x.f.ctx, wrongDomain); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("unproved domain selector enabled a provider", err)
	}
	revokeEnableTestProof(t, x)
	if out, err := service.ProviderEnable(x.f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("revoked primary proof enabled a disabled provider", err)
	}
}

func TestNativeProviderEnableBrowserRequiresOriginalCookieCSRFAuthority(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	before := providerEnableBrowserEffectCounts(t, x)
	for _, boundary := range []string{"missing-csrf", "wrong-csrf", "foreign-organization", "foreign-tenant", "denied", "expired-policy", "wrong-epoch", "wrong-context"} {
		t.Run(boundary, func(t *testing.T) {
			b := browser
			switch boundary {
			case "missing-csrf":
				b.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				b.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-organization":
				b.OrganizationID = "foreign-organization"
			case "foreign-tenant":
				b.TenantID = "foreign-tenant"
			default:
				b.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
					e, err := browser.Authority.ObserveProviderEnableAuthorization(ctx, dc, epoch)
					switch boundary {
					case "denied":
						e.Decision.Outcome = authorization.Deny
					case "expired-policy":
						e.ValidUntil = dc.Request.Environment.Time
					case "wrong-epoch":
						e.ActorAuthorizationVersion++
					case "wrong-context":
						e.Context.Request.Resource.ID = "another-organization"
					}
					return e, err
				})
			}
			service := providerEnableBrowserService(t, x, b)
			if out, err := service.ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); err == nil || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
				t.Fatal("invalid original browser custody enabled provider", err)
			}
		})
	}
	if out, err := x.service.ProviderEnable(x.f.ctx, x.request); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" {
		t.Fatal("bearer entry accepted a cookie-restricted original session", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != before {
		t.Fatal("denied original browser calls retained enablement effects")
	}
}

func TestNativeProviderEnableBrowserRecoveryRequiresCurrentOriginalCustody(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	service := providerEnableBrowserService(t, x, browser)
	out, err := service.ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
	if err != nil || !out.Provider.Enabled {
		t.Fatal(err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if denied, err := service.ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" || denied.Completion.Binding.CommandID != "" {
		t.Fatal("withdrawn original browser CSRF disclosed retained enablement", err)
	}
	browser.CSRF = currentToken
	if recovered, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); err != nil || !reflect.DeepEqual(recovered, out) {
		t.Fatal("current original browser custody lost original keyed result", err)
	}
	browser.Authority = enablePolicy{deny: true}
	if denied, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x)); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("withdrawn current enablement authority disclosed retained result", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("recovery authority checks changed durable effects")
	}
}

func TestNativeProviderEnableBrowserWithholdsCommittedReceiptOnFinalDisclosureDenial(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	before := providerEnableBrowserEffectCounts(t, x)
	originalOwner := browser.Authority
	var observations atomic.Int32
	browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
		evidence, err := originalOwner.ObserveProviderEnableAuthorization(ctx, dc, epoch)
		if observations.Add(1) == 2 {
			evidence.Decision.Outcome = authorization.Deny
		}
		return evidence, err
	})
	request := providerEnableBrowserRequest(x)
	out, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if !errors.Is(err, sso.ErrForbidden) || observations.Load() != 2 || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("final browser authorization denial disclosed the committed receipt", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("final disclosure denial changed the single actual committed effect set")
	}
	var command identity.CommandID
	var enabled bool
	var version string
	if err = x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT (SELECT command_id FROM sso_providers.enable_receipts),enabled,metadata_version::text FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&command, &enabled, &version); err != nil || command == "" || !enabled || version != "3" {
		t.Fatal("disclosure denial lost or repeated the actual enabled successor", err)
	}
	browser.Authority = originalOwner
	current := providerEnableBrowserService(t, x, browser)
	recovered, err := current.ProviderEnable(x.f.ctx, request)
	if err != nil || !recovered.Provider.Enabled || recovered.Provider.Version != 3 || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || recovered.Completion.Binding.CommandID != command {
		t.Fatal("current authorization failed to recover the original acknowledged enablement", err)
	}
	replay, err := current.ProviderEnable(x.f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, recovered) || providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("authorized recovery changed the original receipt or repeated effects", err)
	}
}

func TestNativeProviderEnableBrowserWithholdsUnknownCorrelationOnFinalDisclosureDenial(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	before := providerEnableBrowserEffectCounts(t, x)
	originalOwner := browser.Authority
	var observations atomic.Int32
	browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
		evidence, err := originalOwner.ObserveProviderEnableAuthorization(ctx, dc, epoch)
		if observations.Add(1) == 2 {
			evidence.Decision.Outcome = authorization.Deny
		}
		return evidence, err
	})
	pool, fault := providerLossPool(t, x.f, "UPDATE sso_providers.providers SET enabled=true")
	service, err := ssopg.NewProviderEnableBrowserService(pool, x.config, browser)
	if err != nil {
		t.Fatal(err)
	}
	request := providerEnableBrowserRequest(x)
	out, err := service.ProviderEnable(x.f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.Is(err, sso.ErrForbidden) || errors.As(err, &unknown) || observations.Load() != 2 || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("final browser authorization denial disclosed unknown command correlation", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("unknown-outcome disclosure denial changed the actual committed effect set")
	}
	var command identity.CommandID
	if err = x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT command_id FROM sso_providers.enable_receipts`).Scan(&command); err != nil || command == "" {
		t.Fatal("unknown attempt lost its actual original command", err)
	}
	browser.Authority = originalOwner
	recovered, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, request)
	if err != nil || !recovered.Provider.Enabled || recovered.Completion.Binding.CommandID != command || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("current authorization could not reconcile the same key without extra effects", err)
	}
}

func TestNativeProviderEnableBrowserFencesChangedPrimaryCustody(t *testing.T) {
	for _, boundary := range []string{"csrf", "session", "actor-authorization", "organization"} {
		t.Run(boundary, func(t *testing.T) {
			x, browser := newProviderEnableBrowserFixture(t)
			original := browser.Authority
			var once sync.Once
			browser.Authority = providerEnableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
				e, err := original.ObserveProviderEnableAuthorization(ctx, dc, epoch)
				if err != nil {
					return e, err
				}
				once.Do(func() {
					switch boundary {
					case "csrf":
						var token session.CSRFToken
						token, err = session.NewCSRFToken()
						if err == nil {
							err = providerUpdateBrowserCSRF(ctx, x.f, browser.CSRFKeys[0], token)
						}
					case "session":
						_, err = x.f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id='org-test-basic' AND session_id='session-owner'`)
					case "actor-authorization":
						_, err = x.f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id='org-test-basic' AND policy_namespace='users' AND subject_id='owner'`)
					case "organization":
						_, err = x.f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id='org-test-basic' AND user_id='owner'`)
					}
				})
				return e, err
			})
			out, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
			if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
				t.Fatal("changed primary original browser authority passed native write fence", err)
			}
			var enabled bool
			var version string
			if err = x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT enabled,metadata_version::text FROM sso_providers.providers WHERE provider_id=$1`, x.request.ProviderID).Scan(&enabled, &version); err != nil || enabled || version != "2" {
				t.Fatal("withdrawn primary authority left enabled successor", err)
			}
		})
	}
}

func TestNativeProviderEnableBrowserRecoversOriginalUnknownOutcome(t *testing.T) {
	x, browser := newProviderEnableBrowserFixture(t)
	pool, fault := providerLossPool(t, x.f, "UPDATE sso_providers.providers SET enabled=true")
	service, err := ssopg.NewProviderEnableBrowserService(pool, x.config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.As(err, &unknown) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Provider.ID != "" || unknown.CommandID == "" {
		t.Fatal("fixture did not retain original unknown browser enablement", err)
	}
	after := providerEnableBrowserEffectCounts(t, x)
	revokeEnableTestProof(t, x)
	recovered, err := providerEnableBrowserService(t, x, browser).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
	if err != nil || !recovered.Provider.Enabled || recovered.Completion.Binding.CommandID != unknown.CommandID || recovered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("browser retry did not recover exact original unknown outcome", err)
	}
	if providerEnableBrowserEffectCounts(t, x) != after {
		t.Fatal("unknown-outcome browser recovery repeated native effects")
	}
}
