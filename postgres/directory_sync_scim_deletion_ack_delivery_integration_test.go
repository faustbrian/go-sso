//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySyncSCIMDeletionAcknowledgementDeliversActualRetirementProof(t *testing.T) {
	x := newManagedDirectoryDeletionFixtureWithProfile(t, managedDirectoryDeletionProfile{externalIDs: true})
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	steps, err := (scimpostgres.ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the actual managed SCIM SSO checkpoint migration", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the actual managed SCIM SSO checkpoint migration", err)
	}
	installDirectoryDeletionOrganizationSchema(t, x)
	terminalBulkParent := prepareDirectoryDeletionTerminalBulkMutation(t, x)
	prepareDirectoryDeletionStandalonePatch(t, x)
	deletion := pendingDirectoryDeletion(t, x)
	evidenceKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x82, 0xb3})
	if err != nil {
		t.Fatal(err)
	}
	producer, err := x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey},
	})
	if err != nil {
		t.Fatal("select the real exact-source SSO retirement producer", err)
	}
	retired, err := producer.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion,
		directoryGenerationKey(t, "directory-deletion-actual-proof-retirement"))
	if err != nil || retired.CommandID == "" || !retired.Acknowledgement.Valid() {
		t.Fatal("retire the actual managed source through its native SSO owner", err)
	}
	proof := retired.Acknowledgement
	record := proof.Record()
	if record.CascadeID != identity.CascadeID(deletion.CascadeID) || record.Generation != deletion.Generation ||
		record.EventID != deletion.TriggerEventID || record.ConsumerID != "sso" || record.EvidenceKeyVersion != 7 {
		t.Fatal("the native producer did not bind proof to the actual admitted managed deletion")
	}
	wire, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	receiver, err := x.managed.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey})
	if err != nil || receiver == nil || receiver == x.managed {
		t.Fatal("select the actual managed SCIM receiver with the producer's dedicated evidence key", err)
	}
	preserved := directoryDeletionDeliveryPreserved(t, x, "")
	requestKey := directoryGenerationKey(t, "directory-deletion-actual-proof-delivery")
	accepted, err := receiver.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, x.admin, deletion, proof, requestKey)
	if err != nil || accepted.CommandID == "" || accepted.CommandID == retired.CommandID || accepted.Acknowledgement.Record() != record {
		t.Fatal("deliver the original real SSO proof through a distinct native SCIM command", err)
	}
	acceptedWire, err := accepted.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(acceptedWire, wire) {
		clear(acceptedWire)
		t.Fatal("the SCIM receiver resealed or replaced the actual producer's canonical proof", err)
	}
	clear(acceptedWire)
	var stored []byte
	var storedCommand string
	var keyVersion uint32
	var occurredAt time.Time
	var checkpoints, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.acknowledgement,a.applied_command_id,a.key_version,a.occurred_at,
 (SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.sso-ack'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND r.action='identity.scim.connection-delete.sso-ack' AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='scim.connection_deletion_sso.acknowledged.v1')
 FROM scim.connection_delete_sso_acknowledgements a WHERE a.cascade_id=$1 AND a.generation=$2`,
		string(deletion.CascadeID), deletion.Generation).Scan(&stored, &storedCommand, &keyVersion, &occurredAt,
		&checkpoints, &commands, &audits, &events); err != nil {
		t.Fatal("read the accepted original proof and its same-command native effects", err)
	}
	defer clear(stored)
	if !bytes.Equal(stored, wire) || storedCommand != string(accepted.CommandID) || keyVersion != record.EvidenceKeyVersion ||
		occurredAt.UnixMicro() != record.OccurredAtMicroseconds || checkpoints != 1 || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("delivery did not retain exactly one original proof, key and time with its native command, audit and event")
	}
	var journal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed'`, storedCommand).Scan(&journal); err != nil {
		t.Fatal("read the distinct native SCIM acknowledgement command receipt", err)
	}
	defer clear(journal)
	var receipt identity.CommandResult
	if json.Unmarshal(journal, &receipt) != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Binding.CommandID != accepted.CommandID || receipt.Binding.TenantID != x.scope.TenantID ||
		receipt.Binding.OperationID != "identity.scim.connection-delete.sso-ack" ||
		receipt.Binding.SchemaID != "scim-connection-delete-sso-ack-v1" || receipt.Binding.SchemaVersion != 1 ||
		receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		t.Fatal("actual proof delivery did not retain its own native 0-to-1 SCIM feature receipt")
	}
	if directoryDeletionDeliveryPreserved(t, x, accepted.CommandID) != preserved {
		t.Fatal("delivery changed producer proof, prior history, provider, memberships, provisioning or sibling state")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
	stable := directoryDeletionDeliverySnapshot(t, x)
	rotated, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x62, 0x93, 0xc4})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		reconstructed, err := x.managed.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey, 8: rotated})
		if err != nil {
			t.Fatal("reconstruct the native receiver retaining the original producer evidence key", err)
		}
		replayed, err := reconstructed.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, x.admin, deletion, proof, requestKey)
		if err != nil || replayed.CommandID != accepted.CommandID || replayed.Acknowledgement.Record() != record {
			t.Fatal("exact delivery replay did not return the original native SCIM command and producer checkpoint", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) {
			clear(replayedWire)
			t.Fatal("delivery replay changed the producer's original proof bytes, time or signing key", err)
		}
		clear(replayedWire)
		if directoryDeletionDeliverySnapshot(t, x) != stable {
			t.Fatal("delivery replay changed a checkpoint, native command, request mapping, audit, event or sibling")
		}
	}
	sibling := x.sibling.Connection.Scope()
	live, err := x.managed.DirectoryGroupsSource(f.ctx, scim.Scope{TenantID: sibling.TenantID, OrganizationID: sibling.OrganizationID,
		ProviderID: string(sibling.ProviderID), ConnectionID: string(sibling.ProviderConnectionID)})
	if err != nil || live == nil {
		t.Fatal("delivering one source's proof removed its live sibling's directory authority", err)
	}
	if _, err := live.ObserveDirectorySource(f.ctx, scim.Scope{TenantID: sibling.TenantID, OrganizationID: sibling.OrganizationID,
		ProviderID: string(sibling.ProviderID), ConnectionID: string(sibling.ProviderConnectionID)}); err != nil {
		t.Fatal("the live sibling could not observe its original source after exact proof delivery", err)
	}
	if directoryDeletionDeliverySnapshot(t, x) != stable {
		t.Fatal("observing the unaffected sibling changed retained delivery state")
	}
	organizationKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(17, [32]byte{0x93, 0x24, 0x61})
	if err != nil {
		t.Fatal(err)
	}
	organizationReceiver, err := receiver.WithConnectionDeletionOrganizationAcknowledgements(17,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{17: organizationKey})
	if err != nil {
		t.Fatal("select the native organization signer separately from the accepted SSO verifier", err)
	}
	progress, err := organizationReceiver.RunConnectionDeletionBulkProgress(f.ctx, x.admin,
		scimpostgres.ConnectionDeletionBulkProgressScope{Inventory: deletion},
		directoryGenerationKey(t, "directory-deletion-organization-terminal-bulk"))
	if err != nil || progress.CommandID == "" || progress.Revision != 1 || !progress.Exhausted || progress.After != terminalBulkParent || progress.BlockedOn != "" {
		t.Fatal("exhaust the original pending connection's genuine terminal Bulk workload through its native owner", err)
	}
	organizationPreserved := directoryDeletionDeliveryPreserved(t, x, "")
	organizationRequestKey := directoryGenerationKey(t, "directory-deletion-organization-acknowledgement")
	organizationAccepted, err := organizationReceiver.AcknowledgeConnectionDeletionOrganization(f.ctx, x.admin, deletion, organizationRequestKey)
	if err != nil || organizationAccepted.CommandID == "" || organizationAccepted.CommandID == accepted.CommandID ||
		organizationAccepted.CommandID == retired.CommandID || organizationAccepted.CommandID == progress.CommandID || !organizationAccepted.Acknowledgement.Valid() {
		t.Fatal("acknowledge organization preservation after genuine SSO acceptance and scoped native Bulk exhaustion", err)
	}
	organizationRecord := organizationAccepted.Acknowledgement.Record()
	wantOrganizationRecord := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(deletion.CascadeID), Generation: deletion.Generation, ConsumerID: "scim/organization", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: deletion.TriggerEventID,
		EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		EvidenceKeyVersion: 17, OccurredAtMicroseconds: organizationRecord.OccurredAtMicroseconds, Digest: organizationRecord.Digest,
	}
	if organizationRecord != wantOrganizationRecord || organizationRecord.Digest == ([32]byte{}) || organizationRecord.OccurredAtMicroseconds <= 0 {
		t.Fatal("organization preservation lost the original cascade, trigger, consumer or independent signing key")
	}
	organizationWire, err := organizationAccepted.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(organizationWire)
	parsedOrganization, err := identity.ParseLifecycleAcknowledgementV1(organizationWire, organizationKey)
	if err != nil || parsedOrganization.Record() != organizationRecord {
		t.Fatal("the native organization proof did not authenticate under its separately configured signer", err)
	}
	var organizationStored []byte
	var organizationCommand string
	var organizationKeyVersion uint32
	var organizationOccurredAt time.Time
	var bulkRevision uint64
	var retainedSSOWire []byte
	var retainedSSOCommand, bulkCommand string
	var bulkExhausted bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.acknowledgement,a.applied_command_id,a.key_version,a.occurred_at,a.bulk_revision,
 s.acknowledgement,s.applied_command_id,p.exhausted,p.command_id,
 (SELECT count(*) FROM scim.connection_delete_organization_acknowledgements),
 (SELECT count(*) FROM identity.commands c WHERE c.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.organization-ack'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND r.action='identity.scim.connection-delete.organization-ack' AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='scim.connection_deletion_organization.acknowledged.v1')
 FROM scim.connection_delete_organization_acknowledgements a
 JOIN scim.connection_delete_sso_acknowledgements s USING(cascade_id,generation)
 JOIN scim.connection_delete_bulk_progress p ON p.cascade_id=a.cascade_id AND p.generation=a.generation AND p.revision=a.bulk_revision
 WHERE a.cascade_id=$1 AND a.generation=$2`,
		string(deletion.CascadeID), deletion.Generation).Scan(&organizationStored, &organizationCommand, &organizationKeyVersion,
		&organizationOccurredAt, &bulkRevision, &retainedSSOWire, &retainedSSOCommand, &bulkExhausted, &bulkCommand,
		&checkpoints, &commands, &audits, &events); err != nil {
		t.Fatal("read the original organization checkpoint and its native command, audit and event", err)
	}
	defer clear(organizationStored)
	defer clear(retainedSSOWire)
	if !bytes.Equal(organizationStored, organizationWire) || organizationCommand != string(organizationAccepted.CommandID) ||
		organizationKeyVersion != organizationRecord.EvidenceKeyVersion || organizationOccurredAt.UnixMicro() != organizationRecord.OccurredAtMicroseconds ||
		bulkRevision != progress.Revision || bulkCommand != string(progress.CommandID) || !bulkExhausted ||
		retainedSSOCommand != string(accepted.CommandID) || !bytes.Equal(retainedSSOWire, wire) ||
		checkpoints != 1 || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("organization acceptance did not retain one original signed checkpoint bound to the exact exhausted Bulk revision and native effects")
	}
	if directoryDeletionDeliveryPreserved(t, x, organizationAccepted.CommandID) != organizationPreserved {
		t.Fatal("organization acceptance changed local memberships, provider, original SSO proof, deletion admission or sibling state")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
	rotatedOrganizationKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(18, [32]byte{0x81, 0x42})
	if err != nil {
		t.Fatal(err)
	}
	organizationReconstructed, err := receiver.WithConnectionDeletionOrganizationAcknowledgements(18,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{17: organizationKey, 18: rotatedOrganizationKey})
	if err != nil {
		t.Fatal("reconstruct the organization owner retaining its original signer and accepted SSO verifier", err)
	}
	organizationStable := directoryDeletionOrganizationSnapshot(t, x)
	for range 2 {
		replayed, err := organizationReconstructed.AcknowledgeConnectionDeletionOrganization(f.ctx, x.admin, deletion, organizationRequestKey)
		if err != nil || replayed.CommandID != organizationAccepted.CommandID || replayed.Acknowledgement.Record() != organizationRecord {
			t.Fatal("organization replay did not retain its original command, proof, signing key and occurrence time", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, organizationWire) {
			clear(replayedWire)
			t.Fatal("organization replay replaced its original signed checkpoint bytes", err)
		}
		clear(replayedWire)
		if directoryDeletionOrganizationSnapshot(t, x) != organizationStable {
			t.Fatal("organization replay repeated effects or changed retained Bulk, SSO, membership, provider or sibling state")
		}
	}
	if _, err := live.ObserveDirectorySource(f.ctx, scim.Scope{TenantID: sibling.TenantID, OrganizationID: sibling.OrganizationID,
		ProviderID: string(sibling.ProviderID), ConnectionID: string(sibling.ProviderConnectionID)}); err != nil {
		t.Fatal("organization acceptance removed the unaffected sibling's original directory authority", err)
	}
	if directoryDeletionOrganizationSnapshot(t, x) != organizationStable {
		t.Fatal("observing the unaffected sibling changed retained organization acceptance")
	}
	exerciseDirectoryDeletionVerifierDelivery(t, x, organizationReconstructed, deletion)
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships
 SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND role='owner'`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), string(receipt.Binding.UserID))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("remove the actual original administrator's current role before exact committed replay", err)
	}
	deniedState := directoryDeletionOrganizationSnapshot(t, x)
	denied, err := receiver.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, x.admin, deletion, proof, requestKey)
	if !errors.As(err, new(identity.ForbiddenError)) || denied.CommandID != "" || denied.Acknowledgement.Valid() {
		t.Fatal("exact committed proof delivery replay bypassed current native administrator authority", err)
	}
	if directoryDeletionOrganizationSnapshot(t, x) != deniedState {
		t.Fatal("current-authority denial escalated membership or changed checkpoint, native history or sibling state")
	}
	deniedOrganization, err := organizationReconstructed.AcknowledgeConnectionDeletionOrganization(f.ctx, x.admin, deletion, organizationRequestKey)
	if !errors.As(err, new(identity.ForbiddenError)) || deniedOrganization.CommandID != "" || deniedOrganization.Acknowledgement.Valid() {
		t.Fatal("exact organization replay bypassed the original administrator's current membership authority", err)
	}
	if directoryDeletionOrganizationSnapshot(t, x) != deniedState {
		t.Fatal("denied organization replay changed its checkpoint, native effects, local authority or sibling state")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
}

func installDirectoryDeletionOrganizationSchema(t *testing.T, x managedDirectoryDeletionFixture) {
	t.Helper()
	f := x.provider.f
	groups := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	for _, source := range []migrations.Source{
		scimpostgres.BulkChildExecutionMigrationSource{Base: scimpostgres.BulkAdmissionMigrationSource{Base: groups, Version: 702}, Version: 703},
		scimpostgres.ConnectionDeletionBulkInventoryMigrationSource{Version: 704},
		scimpostgres.ConnectionDeletionBulkProgressMigrationSource{Version: 705},
		scimpostgres.ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 706},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load the native organization acknowledgement prerequisites", err)
		}
		for _, step := range steps {
			if step.Version() < 702 {
				continue
			}
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the native Bulk and organization acknowledgement schema", err)
			}
		}
	}
}

func directoryDeletionDeliveryPreserved(t *testing.T, x managedDirectoryDeletionFixture, acknowledgement identity.CommandID) string {
	t.Helper()
	var protected string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text) FROM organization.organizations o),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'managed_connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c),
 'retirements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,provider_id,connection_id)
  FROM sso_providers.directory_sync_source_retirements r))::text`).Scan(&protected); err != nil {
		t.Fatal("observe actual membership authority, managed siblings and original producer proof without disclosing them", err)
	}
	return directoryDeletionAcknowledgementPreserved(t, x, acknowledgement) + protected
}

func directoryDeletionDeliverySnapshot(t *testing.T, x managedDirectoryDeletionFixture) string {
	t.Helper()
	var checkpoints string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT
 COALESCE(jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation),'[]'::jsonb)::text
 FROM scim.connection_delete_sso_acknowledgements a`).Scan(&checkpoints); err != nil {
		t.Fatal("observe exact retained delivery checkpoints without disclosing them", err)
	}
	return directoryDeletionDeliveryPreserved(t, x, "") + checkpoints
}

func directoryDeletionOrganizationSnapshot(t *testing.T, x managedDirectoryDeletionFixture) string {
	t.Helper()
	var checkpoints string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'organization_acknowledgements',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a),
 'bulk_progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_bulk_progress p),
 'bulk_requests',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'bulk_children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c))::text`).Scan(&checkpoints); err != nil {
		t.Fatal("observe original organization checkpoints and retained native Bulk work without disclosing them", err)
	}
	return directoryDeletionDeliverySnapshot(t, x) + checkpoints
}
