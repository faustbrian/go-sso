//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionLateOutboxFailureRollsBackAdmission(t *testing.T) {
	x, provider := newNativeProviderDeletionFixture(t)
	f := x.f
	router := newProviderRouter(t, x, 4)
	assertRoute(t, x, router, x.proof.Domain, provider, provider, nil)
	var beforeOrganization string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`,
		string(x.proof.TenantID), string(x.proof.OrganizationID)).Scan(&beforeOrganization); err != nil {
		t.Fatal("observe original organization epoch", err)
	}

	// A sequence survives rollback and proves the outbox saw the real
	// provisional tombstone, not an earlier admission failure.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE SEQUENCE sso_providers.deletion_outbox_failure_attempts;
CREATE FUNCTION sso_providers.reject_deletion_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.topic='enterprise_provider.deletion_requested.v1' THEN
  IF NOT EXISTS(SELECT 1 FROM sso_providers.providers
    WHERE deletion_cascade_id IS NOT NULL AND NOT enabled AND metadata_version=4) THEN
   RAISE EXCEPTION 'fixture did not reach the provisional provider tombstone';
  END IF;
  PERFORM nextval('sso_providers.deletion_outbox_failure_attempts');
  RAISE EXCEPTION 'controlled provider deletion outbox rollback';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reject_deletion_outbox BEFORE INSERT ON outbox_messages
FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_deletion_outbox()`); err != nil {
		t.Fatal("install isolated deletion outbox failure", err)
	}
	request := sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}
	failed, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, request)
	if err == nil || !reflect.DeepEqual(failed, sso.ProviderDeleteResult{}) {
		t.Fatal("failed requested event disclosed a deletion cascade", err)
	}
	var reached bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT is_called FROM sso_providers.deletion_outbox_failure_attempts`).Scan(&reached); err != nil || !reached {
		t.Fatal("deletion failed before the requested outbox boundary saw its provisional tombstone", err)
	}

	const effects = `SELECT p.enabled,p.metadata_version::text,p.deletion_cascade_id IS NOT NULL,o.version::text,
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.delete' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic IN ('enterprise_provider.deletion_requested.v1','enterprise_provider.deleted.v1'))
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`
	var enabled, tombstoned bool
	var version, organizationVersion string
	var cascades, consumers, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, effects, string(x.proof.TenantID), string(x.proof.OrganizationID), request.ProviderID).
		Scan(&enabled, &version, &tombstoned, &organizationVersion, &cascades, &consumers, &audits, &events); err != nil ||
		!enabled || tombstoned || version != "3" || organizationVersion != beforeOrganization || cascades != 0 || consumers != 0 || audits != 0 || events != 0 {
		t.Fatal("failed outbox retained a tombstone, authority epoch, success audit, event or pending receipt", err)
	}
	assertRoute(t, x, router, x.proof.Domain, provider, provider, nil)

	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE outbox_messages DISABLE TRIGGER reject_deletion_outbox`); err != nil {
		t.Fatal("remove the isolated test fault", err)
	}
	service := nativeProviderDeletionService(t, x.base, false)
	notCommitted, err := service.ProviderDelete(f.ctx, request)
	var prior identity.NotCommittedError
	if !errors.As(err, &prior) || prior.CommandID == "" || !reflect.DeepEqual(notCommitted, sso.ProviderDeleteResult{}) {
		t.Fatal("exact repeat did not distinguish confirmed rollback from unknown", err)
	}
	changed := request
	changed.ExpectedVersion--
	if rejected, err := service.RetryProviderDelete(f.ctx, changed, prior.CommandID); err == nil || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("a failed deletion opened a retry for different provider intent", err)
	}
	reattempt, err := service.RetryProviderDelete(f.ctx, request, prior.CommandID)
	if err != nil || reattempt.Cascade.Validate() != nil || reattempt.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("an exact, confirmed failed deletion did not admit a new attempt", err)
	}
	replayed, err := service.RetryProviderDelete(f.ctx, request, prior.CommandID)
	if err != nil || !reflect.DeepEqual(replayed, reattempt) {
		t.Fatal("repeating a failed anchor did not recover its one successor", err)
	}
	assertRoute(t, x, router, x.proof.Domain, provider, "", sso.ErrForbidden)
}

func TestNativeProviderDeletionLostCommitRecoversOriginalPendingGeneration(t *testing.T) {
	x, provider := newNativeProviderDeletionFixture(t)
	f := x.f
	var beforeOrganization string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`,
		string(x.proof.TenantID), string(x.proof.OrganizationID)).Scan(&beforeOrganization); err != nil {
		t.Fatal("observe original organization epoch", err)
	}
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.provider_deletion_cascades")
	lossy, err := ssopg.NewProviderService(pool, x.config, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose deletion on the existing lost-acknowledgement pool", err)
	}
	lossy, err = lossy.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal("bind lossy deletion to the original organization", err)
	}
	request := sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}
	failed, err := nativeProviderDeletionService(t, lossy, false).ProviderDelete(f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(failed, sso.ProviderDeleteResult{}) {
		t.Fatal("lost actual commit acknowledgement disclosed a cascade or lost the original command", fault.seen.Load(), fault.lost.Load(), err)
	}
	var originalCascade []byte
	var originalGeneration, originalCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT cascade_id,generation::text,command_id FROM sso_providers.provider_deletion_cascades`).
		Scan(&originalCascade, &originalGeneration, &originalCommand); err != nil || len(originalCascade) != 16 || originalGeneration != "1" || originalCommand != string(unknown.CommandID) {
		t.Fatal("lost acknowledgement did not commit the original pending generation", err)
	}
	if rejected, err := nativeProviderDeletionService(t, x.base, false).RetryProviderDelete(f.ctx, request, unknown.CommandID); err == nil || !reflect.DeepEqual(rejected, sso.ProviderDeleteResult{}) {
		t.Fatal("a committed operation was accepted as a failed retry anchor", err)
	}
	if denied, err := nativeProviderDeletionService(t, x.base, true).ProviderDelete(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderDeleteResult{}) {
		t.Fatal("denied recovery disclosed the original pending generation", err)
	}
	recovered, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, request)
	if err != nil || recovered.Cascade.Validate() != nil || string(recovered.Cascade.CascadeID) != base64.RawURLEncoding.EncodeToString(originalCascade) ||
		recovered.Cascade.Generation != 1 || recovered.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("authorized exact repeat did not recover the original pending generation", err)
	}
	replay, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, recovered) {
		t.Fatal("second exact repeat changed the original pending result", err)
	}

	const effects = `SELECT p.enabled,p.metadata_version::text,p.deletion_cascade_id=$4,(o.version-1)::text,
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades WHERE state='pending' AND generation=1),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending' AND generation=1),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.delete' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deletion_requested.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`
	var enabled, originalTombstone bool
	var version, organizationPredecessor string
	var cascades, consumers, audits, requested, terminal int
	if err := f.pool.Raw().QueryRow(f.ctx, effects, string(x.proof.TenantID), string(x.proof.OrganizationID), request.ProviderID, originalCascade).
		Scan(&enabled, &version, &originalTombstone, &organizationPredecessor, &cascades, &consumers, &audits, &requested, &terminal); err != nil ||
		enabled || !originalTombstone || version != "4" || organizationPredecessor != beforeOrganization || cascades != 1 || consumers != 9 || audits != 1 || requested != 1 || terminal != 0 {
		t.Fatal("lost-acknowledgement recovery duplicated or omitted the original deletion effects", err)
	}
}
