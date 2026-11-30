//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySyncSCIMDeletionAcknowledgementRetiresExactSourceAndReplaysOriginal(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	generation := x.start(t)
	settled, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{
		GenerationID: generation.ID, ExpectedVersion: generation.Version,
		Key: directoryGenerationKey(t, "directory-deletion-ack-prior-generation"),
	})
	if err != nil || settled.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("retain a genuinely settled generation before deleting its managed source", err)
	}
	deletion := pendingDirectoryDeletion(t, x)
	preserved := directoryDeletionAcknowledgementPreserved(t, x, "")
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x17, 0x43, 0xa1})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	})
	if err != nil || selected == nil || selected == x.sync {
		t.Fatal("select a detached exact managed-source acknowledgement service", err)
	}
	var before time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	requestKey := directoryGenerationKey(t, "directory-deletion-ack-empty-source")
	result, err := selected.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, requestKey)
	if err != nil || result.CommandID == "" || !result.Acknowledgement.Valid() {
		t.Fatal("acknowledge the exact pending source with no open directory generation", err)
	}
	var after time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	record := result.Acknowledgement.Record()
	want := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(deletion.CascadeID), Generation: deletion.Generation,
		ConsumerID: "sso", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: deletion.TriggerEventID,
		EventSchemaMajor: 1, EventSchemaMinor: 0, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, EvidenceKeyVersion: 7,
		OccurredAtMicroseconds: record.OccurredAtMicroseconds, Digest: record.Digest,
	}
	if record != want || record.Digest == ([32]byte{}) || record.OccurredAtMicroseconds < before.UnixMicro() || record.OccurredAtMicroseconds > after.UnixMicro() {
		t.Fatal("signed sso V1 evidence lost the admitted cascade, generation, trigger, contract, key or database time")
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	parsed, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil || parsed.Record() != record {
		t.Fatal("the returned canonical evidence does not authenticate with its retained signing key", err)
	}
	var command string
	var stored []byte
	var keyVersion uint32
	var occurredAt time.Time
	var retirements, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.applied_command_id,r.acknowledgement,r.key_version,r.occurred_at,
 (SELECT count(*) FROM sso_providers.directory_sync_source_retirements),
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.result_version=1 AND c.purpose='identity.sso.directory-sync-scim-deletion-acknowledge'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64') AND a.outcome=1
  AND a.action='identity.sso.directory-sync-scim-deletion-acknowledge' AND a.subject_type='directory_sync'),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='sso.directory_sync.scim_deletion_acknowledged.v1')
 FROM sso_providers.directory_sync_source_retirements r
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4
 AND r.cascade_id=$5 AND r.generation=$6`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID,
		string(deletion.CascadeID), deletion.Generation).Scan(&command, &stored, &keyVersion, &occurredAt, &retirements, &commands, &audits, &events); err != nil {
		t.Fatal("read the exact retirement and its same-command journal, successful audit and outbox effects", err)
	}
	defer clear(stored)
	if command != string(result.CommandID) || !bytes.Equal(stored, wire) || keyVersion != record.EvidenceKeyVersion ||
		occurredAt.UnixMicro() != record.OccurredAtMicroseconds || retirements != 1 || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("retirement did not persist exactly one returned acknowledgement and the same native command effects")
	}
	var journal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed'`, string(result.CommandID)).Scan(&journal); err != nil {
		t.Fatal("read the actual native retirement command receipt", err)
	}
	defer clear(journal)
	var receipt identity.CommandResult
	if json.Unmarshal(journal, &receipt) != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Binding.CommandID != result.CommandID || receipt.Binding.RecordID != x.scope.ConnectionID ||
		receipt.Binding.OperationID != "identity.sso.directory-sync-scim-deletion-acknowledge" ||
		receipt.Binding.SchemaID != "sso-directory-sync-scim-deletion-ack-v1" || receipt.Binding.SchemaVersion != 1 ||
		receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		t.Fatal("retirement did not retain the actual exact-source 0-to-1 native feature receipt")
	}
	if directoryDeletionAcknowledgementPreserved(t, x, result.CommandID) != preserved {
		t.Fatal("acknowledgement changed the provider, managed deletion, other consumers, provisioning or prior history")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
	stable := directoryDeletionAcknowledgementSnapshot(t, x)
	rotatedKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x28, 0x54, 0xb2})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		restarted, err := x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
			CurrentKeyVersion: 8, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key, 8: rotatedKey},
		})
		if err != nil {
			t.Fatal("reconstruct with a new current key and the original retained evidence key", err)
		}
		replayed, err := restarted.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, requestKey)
		if err != nil || replayed.CommandID != result.CommandID || replayed.Acknowledgement.Record() != record {
			t.Fatal("exact keyed replay did not return the original command, signature and timestamp", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) {
			clear(replayedWire)
			t.Fatal("retained-key replay resealed or changed the original canonical proof", err)
		}
		clear(replayedWire)
		if directoryDeletionAcknowledgementSnapshot(t, x) != stable {
			t.Fatal("exact replay added or changed a retirement, command, request mapping, audit or outbox effect")
		}
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
	denied, err := selectDirectoryDeletionObserver(t, x, managedDirectoryAdminPolicy{deny: true}).WithSCIMDeletionAcknowledgements(
		ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
			CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
		})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := denied.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, requestKey); err == nil || out.CommandID != "" || out.Acknowledgement.Valid() {
		t.Fatal("an exact retained replay bypassed current administrator authorization", err)
	}
	changed := deletion
	changed.TriggerEventID = strings.Repeat("a", 64)
	if out, err := selected.AcknowledgeSCIMDeletionDirectorySource(f.ctx, changed, requestKey); err == nil || out.CommandID != "" || out.Acknowledgement.Valid() {
		t.Fatal("the original key disclosed acknowledgement for a changed trigger event", err)
	}
	if directoryDeletionAcknowledgementSnapshot(t, x) != stable {
		t.Fatal("current-authority denial or changed-trigger replay changed retained proof or native history")
	}

	legacy, err := x.provider.base.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	start := directorySelectedStartRequest(t, x.directoryGroupApplyFixture, "directory-deletion-ack-legacy-start")
	beforeStart := directorySelectedStartStoredEffects(t, x.directoryGroupApplyFixture)
	if out, err := legacy.Start(f.ctx, start); err == nil || out.Generation != (ssopg.DirectorySyncGeneration{}) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an unselected legacy writer admitted another generation of the retired exact source", err)
	}
	if directorySelectedStartStoredEffects(t, x.directoryGroupApplyFixture) != beforeStart {
		t.Fatal("rejected legacy writer created generation, success audit or lifecycle event")
	}
	sibling, err := x.provider.base.DirectorySync(string(x.sibling.Connection.Scope().ProviderConnectionID), managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	start.Key = directoryGenerationKey(t, "directory-deletion-ack-live-sibling")
	if out, err := sibling.Start(f.ctx, start); err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted ||
		out.Generation.ID == "" || out.Generation.State != ssopg.DirectorySyncRunning || out.Generation.Number != 1 {
		t.Fatal("retiring one exact managed source prevented a distinct live sibling from starting", err)
	}
}

func TestNativeDirectorySyncSCIMDeletionAcknowledgementRecoversLostCommitWithoutRepeatingEffects(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	deletion := pendingDirectoryDeletion(t, x)
	preserved := directoryDeletionAcknowledgementPreserved(t, x, "")
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x4a, 0x76, 0xd4})
	if err != nil {
		t.Fatal(err)
	}
	reconstruct := func(pool *database.Pool) *ssopg.DirectorySyncService {
		t.Helper()
		provider, err := ssopg.NewProviderService(pool, x.provider.config, x.admin, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		provider, err = provider.ForOrganization(string(x.scope.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		sync, err := provider.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		source, err := x.managed.SelectDirectoryStartSource(x.scope)
		if err != nil {
			t.Fatal(err)
		}
		sync, err = sync.WithManagedSCIMSource(source)
		if err != nil {
			t.Fatal(err)
		}
		sync, err = sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
			CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
		})
		if err != nil {
			t.Fatal(err)
		}
		return sync
	}
	lossPool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.directory_sync_source_retirements")
	requestKey := directoryGenerationKey(t, "directory-deletion-ack-lost-commit")
	lost, err := reconstruct(lossPool).AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, requestKey)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.CommandID != "" || lost.Acknowledgement.Valid() {
		t.Fatal("a lost actual retirement COMMIT disclosed provisional proof or lost its typed recovery identity", err)
	}
	var command string
	var wire []byte
	var retirements, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.applied_command_id,r.acknowledgement,
 (SELECT count(*) FROM sso_providers.directory_sync_source_retirements),
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.sso.directory-sync-scim-deletion-acknowledge'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64') AND a.outcome=1
  AND a.action='identity.sso.directory-sync-scim-deletion-acknowledge'),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='sso.directory_sync.scim_deletion_acknowledged.v1')
 FROM sso_providers.directory_sync_source_retirements r
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4
 AND r.cascade_id=$5 AND r.generation=$6`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID,
		string(deletion.CascadeID), deletion.Generation).Scan(&command, &wire, &retirements, &commands, &audits, &events); err != nil ||
		command != string(unknown.CommandID) || retirements != 1 || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("the lost response did not leave one genuine committed original retirement and its native effects", err)
	}
	defer clear(wire)
	original, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil || original.Record().CascadeID != identity.CascadeID(deletion.CascadeID) ||
		original.Record().Generation != deletion.Generation || original.Record().EventID != deletion.TriggerEventID || original.Record().ConsumerID != "sso" {
		t.Fatal("lost-commit retirement did not retain authentic exact-source evidence", err)
	}
	if directoryDeletionAcknowledgementPreserved(t, x, unknown.CommandID) != preserved {
		t.Fatal("lost-commit retirement changed original provider, managed deletion, provisioning or prior history")
	}
	stable := directoryDeletionAcknowledgementSnapshot(t, x)
	for range 2 {
		recovered, err := reconstruct(f.pool).AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, requestKey)
		if err != nil || recovered.CommandID != unknown.CommandID || recovered.Acknowledgement.Record() != original.Record() {
			t.Fatal("fresh authorized exact-key recovery did not return the original committed acknowledgement", err)
		}
		recoveredWire, err := recovered.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(recoveredWire, wire) {
			clear(recoveredWire)
			t.Fatal("lost-commit recovery changed the original canonical signed proof", err)
		}
		clear(recoveredWire)
		if directoryDeletionAcknowledgementSnapshot(t, x) != stable {
			t.Fatal("lost-commit recovery repeated or changed retirement, journal, request mapping, audit or outbox effects")
		}
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
}

func TestNativeDirectorySyncSCIMDeletionAcknowledgementRejectsOpenGenerationWithoutRetirement(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	generation := x.start(t)
	deletion := pendingDirectoryDeletion(t, x)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x39, 0x65, 0xc3})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := directorySelectedStartStoredEffects(t, x.directoryGroupApplyFixture)
	result, err := selected.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion,
		directoryGenerationKey(t, "directory-deletion-ack-open-generation"))
	if err == nil || result.CommandID != "" || result.Acknowledgement.Valid() {
		t.Fatal("a genuine open directory generation produced or disclosed retirement acknowledgement", err)
	}
	var retirements, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.directory_sync_source_retirements),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-scim-deletion-acknowledge' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.scim_deletion_acknowledged.v1')`).Scan(&retirements, &audits, &events); err != nil ||
		retirements != 0 || audits != 0 || events != 0 {
		t.Fatal("open-work denial persisted retirement evidence, success audit or acknowledgement event", err)
	}
	if observed, err := x.sync.Status(f.ctx, generation.ID); err != nil || observed != generation {
		t.Fatal("acknowledgement denial changed the genuine open native generation", err)
	}
	if directorySelectedStartStoredEffects(t, x.directoryGroupApplyFixture) != before {
		t.Fatal("acknowledgement denial changed native Start success history")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
}

func installDirectoryDeletionAcknowledgementSchema(t *testing.T, x managedDirectoryDeletionFixture) {
	t.Helper()
	f := x.provider.f
	steps, err := (ssopg.DirectorySyncSourceRetirementMigrationSource{Version: 700}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the real forward-only source retirement expansion", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the real forward-only source retirement expansion", err)
	}
}

func assertDirectoryDeletionAcknowledgementOwnerPending(t *testing.T, x managedDirectoryDeletionFixture) {
	t.Helper()
	f := x.provider.f
	var connection, cascade string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state,d.state FROM scim.connections c
 JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&connection, &cascade); err != nil ||
		connection != "deletion-pending" || cascade != "pending" {
		t.Fatal("sso acknowledgement closed the managed connection or its destructive owner's cascade", err)
	}
}

func directoryDeletionAcknowledgementPreserved(t *testing.T, x managedDirectoryDeletionFixture, acknowledgement identity.CommandID) string {
	t.Helper()
	f := x.provider.f
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `WITH excluded AS (SELECT decode(translate($1,'-_','+/')||repeat('=',(4-length($1)%4)%4),'base64') AS id)
 SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.credentials c),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades c),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id) FROM scim.groups g),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE c.command_id<>(SELECT id FROM excluded)),
 'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.request_key_mappings k WHERE k.command_id<>(SELECT id FROM excluded)),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a
  WHERE NOT EXISTS(SELECT FROM audit.identity_command_bindings b WHERE b.event_id=a.record_id AND b.command_id=(SELECT id FROM excluded))),
 'outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e
  WHERE NOT EXISTS(SELECT FROM public.identity_outbox_bindings b WHERE b.effect_id=e.id AND b.command_id=(SELECT id FROM excluded))))::text`,
		string(acknowledgement)).Scan(&snapshot); err != nil {
		t.Fatal("observe original provider, SCIM, directory and native command history without disclosing payloads", err)
	}
	return snapshot
}

func directoryDeletionAcknowledgementSnapshot(t *testing.T, x managedDirectoryDeletionFixture) string {
	t.Helper()
	f := x.provider.f
	var retirement string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,provider_id,connection_id),'[]'::jsonb)::text
 FROM sso_providers.directory_sync_source_retirements r`).Scan(&retirement); err != nil {
		t.Fatal("observe retained exact-source retirement evidence without disclosing it", err)
	}
	return directoryDeletionAcknowledgementPreserved(t, x, "") + retirement
}
