//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySyncSCIMDeletionAcknowledgementDeliversActualRetirementProof(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	steps, err := (scimpostgres.ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the actual managed SCIM SSO checkpoint migration", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the actual managed SCIM SSO checkpoint migration", err)
	}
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
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships
 SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND role='owner'`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), string(receipt.Binding.UserID))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("remove the actual original administrator's current role before exact committed replay", err)
	}
	deniedState := directoryDeletionDeliverySnapshot(t, x)
	denied, err := receiver.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, x.admin, deletion, proof, requestKey)
	if !errors.As(err, new(identity.ForbiddenError)) || denied.CommandID != "" || denied.Acknowledgement.Valid() {
		t.Fatal("exact committed proof delivery replay bypassed current native administrator authority", err)
	}
	if directoryDeletionDeliverySnapshot(t, x) != deniedState {
		t.Fatal("current-authority denial escalated membership or changed checkpoint, native history or sibling state")
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
}

func directoryDeletionDeliveryPreserved(t *testing.T, x managedDirectoryDeletionFixture, acknowledgement identity.CommandID) string {
	t.Helper()
	var protected string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT jsonb_build_object(
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text) FROM organization.organizations o),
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
