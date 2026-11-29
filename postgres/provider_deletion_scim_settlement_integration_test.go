//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func installNativeSCIMSettlement(t *testing.T, x nativeSCIMRetirementFixture) {
	t.Helper()
	for _, source := range []migrations.Source{
		scimpg.SSOProviderConnectionAdmissionFenceMigrationSource{Version: 883},
		scimpg.SSOProviderConnectionSettlementMigrationSource{Version: 884},
		ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 885, ValidationVersion: 886},
		ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 887, ValidationVersion: 888},
		ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 889, ValidationVersion: 890},
		ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 891, ValidationVersion: 892},
		ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 893, ValidationVersion: 894},
		ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 895, ValidationVersion: 896},
	} {
		steps, err := source.Load(x.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := x.f.pool.Raw().Exec(x.f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the SCIM admission and checkpoint prerequisites", err)
			}
		}
	}
}

func selectNativeSCIMConsumer(t *testing.T, service *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x78, 0x94})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := service.WithProviderDeletionSCIMConsumerApplication(ssopg.ProviderDeletionSCIMAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func TestNativeProviderDeletionSCIMSettlementRetiresBoundedPagesAndRecoversOriginal(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	f, c := x.f, x.cascade
	query := ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}
	base := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true)
	if out, err := base.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query); !errors.Is(err, sso.ErrForbidden) || out.Acknowledgement.Valid() {
		t.Fatal("retirement-only profile must not settle the consumer", err)
	}
	service := selectNativeSCIMConsumer(t, base)
	if out, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query); err == nil || out.Progress.Revision != 0 {
		t.Fatal("a missing physical guard must not authorize native SCIM progress", err)
	}
	assertNativeSCIMRetirement(t, x, false)
	installNativeSCIMSettlement(t, x)
	x.preserved = nativeSCIMRetirementPreserved(t, x)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections DISABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
		t.Fatal(err)
	}
	if out, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query); err == nil || out.Progress.Revision != 0 || out.Acknowledgement.Valid() {
		t.Fatal("a disabled SCIM admission fence must not authorize settlement", err)
	}
	assertNativeSCIMRetirement(t, x, false)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections ENABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
		t.Fatal(err)
	}
	if out, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation+1, query); !errors.Is(err, sso.ErrForbidden) || out.Progress.Revision != 0 {
		t.Fatal("a foreign generation disclosed native SCIM progress", err)
	}
	first, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || first.Progress.Revision != 1 || first.Progress.SettledCount != 1 || first.Progress.Exhausted || first.Checkpoint.Outcome != identity.CommitOutcomeCommitted || first.Acknowledgement.Valid() {
		t.Fatal("first bounded page did not retire and checkpoint one connection", err)
	}
	assertNativeSCIMRetirement(t, x, true)
	query.ExpectedRevision = 1
	second, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || second.Progress.Revision != 2 || second.Progress.SettledCount != 2 || second.Progress.Exhausted || second.Acknowledgement.Valid() {
		t.Fatal("full second page must not establish exhaustion", err)
	}
	query.ExpectedRevision = 2
	pool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossy := selectNativeSCIMConsumer(t, nativeSCIMRetirementAdmin(t, x, pool, "owner", false, true))
	unknown, err := lossy.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	var ambiguous identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &ambiguous) || ambiguous.CommandID == "" || unknown.Acknowledgement.Valid() || unknown.Progress.Exhausted {
		t.Fatal("actual terminal COMMIT reply loss exposed provisional signed proof", err)
	}
	query.RecoverCheckpoint = ambiguous.CommandID
	last, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || last.Progress.Revision != 3 || last.Progress.SettledCount != 2 || !last.Progress.Exhausted || !last.Acknowledgement.Valid() {
		t.Fatal("exact terminal recovery did not recover exhaustion and signed proof", err)
	}
	record := last.Acknowledgement.Record()
	if record.ConsumerID != "scim" || record.CascadeID != identity.CascadeID(c.CascadeID) || record.Generation != c.Generation || record.CheckpointVersion != 3 || last.Progress.CommandID != ambiguous.CommandID {
		t.Fatal("terminal proof does not identify the expected consumer, scope, revision and command")
	}
	wire, err := last.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	query.ExpectedRevision, query.RecoverCheckpoint = 0, first.Checkpoint.Binding.CommandID
	replayed, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || replayed.Progress != first.Progress || !reflect.DeepEqual(replayed.Checkpoint, first.Checkpoint) || replayed.Acknowledgement.Valid() {
		t.Fatal("exact original checkpoint could not be recovered after later pages", err)
	}
	var conserved bool
	var retainedWire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connections WHERE provider_id=$1 AND state='revoked')=2
 AND (SELECT count(*) FROM scim.connections WHERE provider_id='independent-provider' AND state='active')=1
 AND (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending' AND consumer_id<>'scim')=8
 AND (SELECT count(*) FROM scim.users WHERE provider_id=$1)=1
 AND (SELECT count(*) FROM sso_providers.provider_deletion_cascades WHERE state='pending' AND legal_hold)=1,
 (SELECT scim_acknowledgement FROM sso_providers.provider_deletion_consumers WHERE state='applied' AND consumer_id='scim')`, string(x.provider)).Scan(&conserved, &retainedWire); err != nil || !conserved || !bytes.Equal(wire, retainedWire) {
		t.Fatal("settlement changed foreign scope, data or any consumer state", err)
	}
}

func TestNativeProviderDeletionSCIMSettlementWithholdsCheckpointOnAmbiguousRetirement(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	f, c := x.f, x.cascade
	installNativeSCIMSettlement(t, x)
	pool, fault := providerLossPool(t, f, "UPDATE scim.connections")
	lossy := selectNativeSCIMConsumer(t, nativeSCIMRetirementAdmin(t, x, pool, "owner", false, true))
	query := ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 64}
	out, err := lossy.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) ||
		out.Blocked.ConnectionID != string(scimRetirementConnection) || out.Blocked.Version != 1 ||
		out.Retirement.Binding.CommandID != unknown.CommandID || out.Progress.Revision != 0 || out.Checkpoint.Feature != nil || out.Acknowledgement.Valid() {
		t.Fatal("ambiguous leaf retirement advanced or acknowledged its page", err)
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM scim.sso_provider_connection_settlement)
 AND EXISTS(SELECT 1 FROM scim.connections WHERE provider_id=$1 AND connection_id=$2 AND state='active')`, string(x.provider), string(scimRetirementSibling)).Scan(&pending); err != nil || !pending {
		t.Fatal("ambiguous retirement skipped the next connection or recorded a checkpoint", err)
	}
	service := selectNativeSCIMConsumer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true))
	retained, err := service.RetireProviderSCIMConnection(f.ctx, x.provider, c.CascadeID, c.Generation, scimRetirementConnection, out.Blocked.Version, "")
	if err != nil || retained.Outcome != identity.CommitOutcomeCommitted || retained.Binding.CommandID != unknown.CommandID {
		t.Fatal("recover the exact native leaf result before advancing", err)
	}
	final, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || !final.Progress.Exhausted || final.Progress.SettledCount != 2 || !final.Acknowledgement.Valid() {
		t.Fatal("authorized resume did not finish the now-known page", err)
	}
}

func TestNativeProviderDeletionSCIMSettlementStopsAtConfiguredConnection(t *testing.T) {
	x := newNativeSCIMRetirementFixture(t)
	f, c := x.f, x.cascade
	// Represent a retained configured connection from before fence installation.
	const configured = "AAAAAAAAAAAAAAAAAAAABM"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,$1,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,$2,effect_digest
 FROM scim.connections WHERE tenant_id=$3 AND provider_id=$4 AND connection_id=$5`, configured, string(commandID(t)), string(scimRetirementTenant), string(x.provider), string(scimRetirementConnection)); err != nil {
		t.Fatal(err)
	}
	installNativeSCIMSettlement(t, x)
	service := selectNativeSCIMConsumer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, true))
	invalidPredecessor := ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 64, FailedCheckpoint: commandID(t)}
	if out, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, invalidPredecessor); err == nil || out.Progress.Revision != 0 || out.Acknowledgement.Valid() {
		t.Fatal("a foreign failed checkpoint admitted progress", err)
	}
	var untouched bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)=3 AND bool_and(state='active') FROM scim.connections WHERE provider_id=$1`, string(x.provider)).Scan(&untouched); err != nil || !untouched {
		t.Fatal("invalid predecessor triggered retirements before authentication", err)
	}
	query := ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 64}
	first, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || first.Progress.SettledCount != 1 || first.Progress.After != string(scimRetirementConnection) || first.Blocked.ConnectionID != configured || first.Progress.Exhausted || first.Acknowledgement.Valid() {
		t.Fatal("bounded page passed an active configured blocker or acknowledged premature settlement", err)
	}
	query.ExpectedRevision = first.Progress.Revision
	blocked, err := service.SettleProviderDeletionSCIMBatch(f.ctx, x.provider, c.CascadeID, c.Generation, query)
	if err != nil || blocked.Blocked.ConnectionID != configured || blocked.Progress != first.Progress || blocked.Checkpoint.Feature != nil || blocked.Acknowledgement.Valid() {
		t.Fatal("a configured-first page must report pending without a new checkpoint", err)
	}
	var conserved bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connections WHERE provider_id=$1 AND connection_id IN ($2,$3) AND state='active')=2
 AND (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending')=9`, string(x.provider), configured, string(scimRetirementSibling)).Scan(&conserved); err != nil || !conserved {
		t.Fatal("configured blocker allowed changes to later targets or consumers", err)
	}
}
