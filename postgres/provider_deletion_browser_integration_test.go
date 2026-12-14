//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerDeletionBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error)

func (f providerDeletionBrowserPolicyFunc) ObserveProviderDeleteAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func newProviderDeletionBrowserFixture(t *testing.T) (providerEnableFixture, ssopg.ProviderDeletionBrowserConfig, sso.ProviderDeleteRequest) {
	t.Helper()
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	installNativeProviderDeletionHistory(t, x.f, true)
	key, err := session.NewCSRFKey(1, []byte("provider-deletion-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(x.f.ctx, x.f, key, token); err != nil {
		t.Fatal("select current original cookie session custody", err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	browser := ssopg.ProviderDeletionBrowserConfig{TenantID: x.proof.TenantID, OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
		Cookie: x.f.auth(string(x.proof.TenantID), "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Deletion: ssopg.ProviderDeletionConfig{Authorization: nativeDeletePolicy{}, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	return x, browser, sso.ProviderDeleteRequest{ProviderID: x.request.ProviderID, ExpectedVersion: 2}
}

func providerDeletionBrowserService(t *testing.T, x providerEnableFixture, b ssopg.ProviderDeletionBrowserConfig) *ssopg.ProviderDeletionBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderDeletionBrowserService(x.f.pool, x.config, b)
	if err != nil {
		t.Fatal("select current native browser deletion admission", err)
	}
	return service
}

type providerDeletionBrowserEffects struct{ keys, commands, effects, cascades, consumers, audits, requested, terminal int }

func providerDeletionBrowserCounts(t *testing.T, f *orgFixture) providerDeletionBrowserEffects {
	t.Helper()
	var counts providerDeletionBrowserEffects
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.delete'),
 (SELECT count(*) FROM sso_providers.command_effects),
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.delete' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deletion_requested.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`).
		Scan(&counts.keys, &counts.commands, &counts.effects, &counts.cascades, &counts.consumers, &counts.audits, &counts.requested, &counts.terminal)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func assertProviderDeletionBrowserOnce(t *testing.T, before, after providerDeletionBrowserEffects, attempts int) {
	t.Helper()
	want := providerDeletionBrowserEffects{before.keys + attempts, before.commands + attempts, before.effects + 1, before.cascades + 1, before.consumers + 9, before.audits + 1, before.requested + 1, before.terminal}
	if after != want {
		t.Fatal("browser deletion did not retain one pending native effect set", after, want)
	}
}

func TestNativeProviderDeletionBrowserAdmitsDisabledProviderAndRecoversOriginal(t *testing.T) {
	x, browser, request := newProviderDeletionBrowserFixture(t)
	f := x.f
	before := providerDeletionBrowserCounts(t, f)
	var enabled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT enabled FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&enabled); err != nil || enabled {
		t.Fatal("browser deletion fixture is not an already disabled provider", err)
	}
	stale := request
	stale.ExpectedVersion--
	if rejected, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, stale); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("stale provider version admitted browser deletion", err)
	}
	out, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, request)
	if err != nil || out.Cascade.Validate() != nil || out.Cascade.Generation != 1 || out.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("original browser did not admit its exact pending deletion cascade", err)
	}
	after := providerDeletionBrowserCounts(t, f)
	assertProviderDeletionBrowserOnce(t, before, after, 1)
	var version, command string
	var sameCascade bool
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT p.enabled,p.metadata_version::text,c.command_id,p.deletion_cascade_id=c.cascade_id FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id WHERE p.provider_id=$1`, request.ProviderID).
		Scan(&enabled, &version, &command, &sameCascade); err != nil || enabled || version != "3" || command == "" || !sameCascade {
		t.Fatal("browser deletion lost exact disabled successor or native command", err)
	}
	replay, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, request)
	if err != nil || !reflect.DeepEqual(out, replay) {
		t.Fatal("restarted browser owner lost original pending deletion result", err)
	}
	if rejected, err := providerDeletionBrowserService(t, x, browser).RetryProviderDelete(f.ctx, request, identity.CommandID(command)); err == nil || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("committed browser deletion became a failed-attempt retry anchor", err)
	}
	denied := browser
	denied.CSRF = session.CSRFToken{}
	if rejected, err := providerDeletionBrowserService(t, x, denied).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("original pending result bypassed current browser custody", err)
	}
	denied = browser
	denied.Deletion.Authorization = nativeDeletePolicy{deny: true}
	if rejected, err := providerDeletionBrowserService(t, x, denied).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("original pending result bypassed current deletion policy", err)
	}
	if providerDeletionBrowserCounts(t, f) != after {
		t.Fatal("browser recovery or denial repeated deletion effects")
	}
}

func TestNativeProviderDeletionBrowserRequiresCurrentOriginalCustody(t *testing.T) {
	x, browser, request := newProviderDeletionBrowserFixture(t)
	f := x.f
	before := providerDeletionBrowserCounts(t, f)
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
				candidate.Deletion.Authorization = providerDeletionBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
					e, err := browser.Deletion.Authorization.ObserveProviderDeleteAuthorization(ctx, dc, epoch)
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
			if out, err := providerDeletionBrowserService(t, x, candidate).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
				t.Fatal("unconfirmed current original custody admitted provider deletion", err)
			}
		})
	}
	if out, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("legacy bearer owner accepted browser session as ambient fallback", err)
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if out, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(canceled, request); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("canceled original browser deletion retained or disclosed a result", err)
	}
	if providerDeletionBrowserCounts(t, f) != before {
		t.Fatal("denied browser custody retained deletion admission effects")
	}
}

func TestNativeProviderDeletionBrowserFencesChangedPrimarySession(t *testing.T) {
	x, browser, request := newProviderDeletionBrowserFixture(t)
	f := x.f
	before := providerDeletionBrowserCounts(t, f)
	original := browser.Deletion.Authorization
	var once sync.Once
	browser.Deletion.Authorization = providerDeletionBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
		e, err := original.ObserveProviderDeleteAuthorization(ctx, dc, epoch)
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
	if out, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("changed complete original session passed native deletion Work fence", err)
	}
	after := providerDeletionBrowserCounts(t, f)
	if after.cascades != before.cascades || after.effects != before.effects || after.consumers != before.consumers || after.audits != before.audits || after.requested != before.requested {
		t.Fatal("withdrawn browser session retained successful deletion effects")
	}
}

func TestNativeProviderDeletionBrowserLostCommitRecoversOriginalPendingCascade(t *testing.T) {
	x, browser, request := newProviderDeletionBrowserFixture(t)
	f := x.f
	before := providerDeletionBrowserCounts(t, f)
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.provider_deletion_cascades")
	service, err := ssopg.NewProviderDeletionBrowserService(pool, x.config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderDelete(f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("lost browser deletion acknowledgement disclosed a result or lost original command", err)
	}
	recovered, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, request)
	if err != nil || recovered.Cascade.Validate() != nil || recovered.Cascade.Generation != 1 || recovered.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("original browser repeat failed exact pending deletion recovery", err)
	}
	var command string
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM sso_providers.provider_deletion_cascades`).Scan(&command); err != nil || command != string(unknown.CommandID) {
		t.Fatal("browser unknown recovery replaced the original native command", err)
	}
	assertProviderDeletionBrowserOnce(t, before, providerDeletionBrowserCounts(t, f), 1)
}

func TestNativeProviderDeletionBrowserRetriesOnlyConfirmedOriginalRollback(t *testing.T) {
	x, browser, request := newProviderDeletionBrowserFixture(t)
	f := x.f
	before := providerDeletionBrowserCounts(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION sso_providers.reject_browser_deletion() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.topic='enterprise_provider.deletion_requested.v1' THEN RAISE EXCEPTION 'controlled browser deletion rollback'; END IF; RETURN NEW; END $$;
CREATE TRIGGER reject_browser_deletion BEFORE INSERT ON outbox_messages FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_browser_deletion()`); err != nil {
		t.Fatal("install isolated required-event rollback", err)
	}
	if out, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("required-event rollback disclosed a pending cascade", err)
	}
	afterFailure := providerDeletionBrowserCounts(t, f)
	if afterFailure.cascades != before.cascades || afterFailure.consumers != before.consumers || afterFailure.effects != before.effects || afterFailure.audits != before.audits || afterFailure.requested != before.requested {
		t.Fatal("rolled-back browser deletion retained provisional domain effects")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE outbox_messages DISABLE TRIGGER reject_browser_deletion`); err != nil {
		t.Fatal("remove isolated required-event rollback", err)
	}
	service := providerDeletionBrowserService(t, x, browser)
	out, err := service.ProviderDelete(f.ctx, request)
	var failed identity.NotCommittedError
	if !errors.As(err, &failed) || failed.CommandID == "" || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("exact original repeat did not identify confirmed rollback", err)
	}
	denied := browser
	denied.CSRF = session.CSRFToken{}
	if out, err := providerDeletionBrowserService(t, x, denied).RetryProviderDelete(f.ctx, request, failed.CommandID); err == nil || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
		t.Fatal("failed original anchor bypassed current browser custody", err)
	}
	retried, err := service.RetryProviderDelete(f.ctx, request, failed.CommandID)
	if err != nil || retried.Cascade.Validate() != nil || retried.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("confirmed original browser rollback did not admit one successor", err)
	}
	replay, err := providerDeletionBrowserService(t, x, browser).RetryProviderDelete(f.ctx, request, failed.CommandID)
	if err != nil || !reflect.DeepEqual(retried, replay) {
		t.Fatal("repeated failed anchor changed original browser retry result", err)
	}
	assertProviderDeletionBrowserOnce(t, before, providerDeletionBrowserCounts(t, f), 2)
}
