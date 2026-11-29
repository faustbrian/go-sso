//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func installSSOOIDCAcknowledgementSchema(t *testing.T, x oidcCredentialRetirementFixture) {
	t.Helper()
	for _, source := range []migrations.Source{
		ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 885, ValidationVersion: 886},
		ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 887, ValidationVersion: 888},
		ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 889, ValidationVersion: 890},
		ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 891, ValidationVersion: 892},
		ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 893, ValidationVersion: 894},
		ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 895, ValidationVersion: 896},
		ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 897, ValidationVersion: 898},
		ssopg.ProviderDeletionSSOConsumerMigrationSource{Version: 899, ValidationVersion: 900},
	} {
		steps, err := source.Load(x.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := x.f.pool.Raw().Exec(x.f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install sequential validated native consumer proof schema", err)
			}
		}
	}
}

func selectSSOOIDCAcknowledgement(t *testing.T, base *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	selected, err := base.WithProviderDeletionSSOOIDCAcknowledgement(ssopg.ProviderDeletionSSOAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: nativeSCIMOrganizationConsumerKey(t)},
	})
	if err != nil || selected == nil || selected == base {
		t.Fatal("select detached native never-enabled OIDC acknowledgement profile", err)
	}
	return selected
}

func ssoOIDCAcknowledgementPreserved(t *testing.T, x oidcCredentialRetirementFixture, cascade organization.CascadeID, retirement identity.CommandID) string {
	t.Helper()
	var state string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE NOT(cascade_id=$1 AND consumer_id='sso')),
 'installed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.credentials c),
 'rotations',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM sso_providers.credential_effects e),
 'original_commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j WHERE command_id IN ($2,$3)),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`,
		nativeSAMLRetirementIDBytes(t, string(cascade)), nativeSAMLRetirementIDBytes(t, string(x.rotation.Completion.Binding.CommandID)), nativeSAMLRetirementIDBytes(t, string(retirement))).Scan(&state); err != nil {
		t.Fatal("observe permanent denial, native rotation/retirement evidence and independent consumers", err)
	}
	return state
}

func TestNativeProviderDeletionSSOOIDCAcknowledgementRequiresOwnRetirementAndRecoversOriginal(t *testing.T) {
	x := newOIDCCredentialRetirementFixture(t)
	f := x.f
	installSSOOIDCAcknowledgementSchema(t, x)
	admin := nativeProviderDeletionService(t, x.base, false)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: 2})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit deletion of the actual never-enabled first-credential OIDC provider", err)
	}
	c, rotation := deleted.Cascade, x.rotation.Completion.Binding.CommandID
	service := selectSSOOIDCAcknowledgement(t, admin)
	denied := selectSSOOIDCAcknowledgement(t, nativeProviderDeletionService(t, x.base, true))
	assertRejected := func(owner *ssopg.ProviderService, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, originalRotation, originalRetirement identity.CommandID) {
		t.Helper()
		before := oidcCredentialRetirementSnapshot(t, x, false)
		out, err := owner.ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, provider, cascade, generation, originalRotation, originalRetirement, "")
		if err == nil || out.Acknowledgement.Valid() || out.Command.Outcome == identity.CommitOutcomeCommitted || out.Command.Feature != nil && out.Command.Feature.AfterVersion != 0 {
			t.Fatal("unselected, denied, foreign or unproved retirement disclosed an SSO acknowledgement", err)
		}
		if oidcCredentialRetirementSnapshot(t, x, false) != before {
			t.Fatal("refused SSO acknowledgement changed installed custody, original history or a consumer")
		}
	}
	assertRejected(service, x.provider, c.CascadeID, c.Generation, rotation, "")
	assertRejected(service, x.provider, c.CascadeID, c.Generation, rotation, commandID(t))
	assertRejected(service, x.provider, c.CascadeID, c.Generation, rotation, rotation)

	// The foreign command is itself a genuine successful credential retirement,
	// not a fabricated journal row or an unrelated operation masquerading as one.
	foreign, err := x.base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://sso-ack-foreign.example.com", "sso-ack-foreign"))
	if err != nil {
		t.Fatal(err)
	}
	foreignRotation, err := nativeCredentialService(t, x.base).ProviderCredentialsRotate(f.ctx, nativeCredentialRequest(t, f, x.config, foreign.Provider.ID, 1, 1))
	if err != nil || foreignRotation.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install foreign first-credential history through its native owner", err)
	}
	foreignDeletion, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: foreign.Provider.ID, ExpectedVersion: 2})
	if err != nil || foreignDeletion.Cascade.Validate() != nil {
		t.Fatal(err)
	}
	foreignRetirement, err := admin.RetireProviderOIDCCredential(f.ctx, sso.ProviderID(foreign.Provider.ID), foreignDeletion.Cascade.CascadeID, foreignDeletion.Cascade.Generation, foreignRotation.Completion.Binding.CommandID, "")
	if err != nil || foreignRetirement.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit a real foreign provider's credential retirement", err)
	}
	assertRejected(service, x.provider, c.CascadeID, c.Generation, rotation, foreignRetirement.Binding.CommandID)
	retirement, err := admin.RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, "")
	if err != nil || retirement.Validate() != nil || retirement.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the exact prerequisite installed credential retirement", err)
	}
	assertRejected(admin, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID)
	assertRejected(denied, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID)
	assertRejected(service, x.provider, c.CascadeID, c.Generation+1, rotation, retirement.Binding.CommandID)
	assertRejected(service, x.provider, organization.CascadeID(commandID(t)), c.Generation, rotation, retirement.Binding.CommandID)
	assertRejected(service, sso.ProviderID(foreign.Provider.ID), c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID)
	assertRejected(service, x.provider, c.CascadeID, c.Generation, x.siblingRotation, retirement.Binding.CommandID)
	setOIDCCredentialRetirementHold(t, x, true)
	before := oidcCredentialRetirementSnapshot(t, x, false)
	held, err := service.ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID, "")
	if err == nil || held.Acknowledgement.Valid() || held.Command.Outcome == identity.CommitOutcomeCommitted || oidcCredentialRetirementSnapshot(t, x, false) != before {
		t.Fatal("current hold permitted acknowledgement of previously retired credential custody", err)
	}
	var failed identity.CommandID
	if held.Command.Binding.CommandID != "" {
		if held.Command.Validate() != nil || held.Command.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("held acknowledgement must prove noncommit before selecting a successor")
		}
		failed = held.Command.Binding.CommandID
	}
	setOIDCCredentialRetirementHold(t, x, false)
	var firstProfile bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT NOT p.enabled AND p.protocol='oidc' AND p.metadata_version=3 AND c.aggregate_version=3
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold AND c.state='pending'
 AND (SELECT count(*)=1 AND bool_and(generation=1) FROM sso_providers.credential_effects WHERE provider_id=p.provider_id)
 AND NOT EXISTS(SELECT 1 FROM sso_providers.enable_receipts e JOIN sso_providers.command_effects x USING(command_id) WHERE x.provider_id=p.provider_id)
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.provider_id=$1`, string(x.provider)).Scan(&firstProfile); err != nil || !firstProfile {
		t.Fatal("native registration/rotation/deletion history must prove the never-enabled initial OIDC profile", err)
	}
	// This fixture never selects a login, logout, token or directory writer.
	// The initial-version profile is the non-admission proof, not fabricated
	// empty protocol tables or a substitute reader for an active deployment.
	preserved := ssoOIDCAcknowledgementPreserved(t, x, c.CascadeID, retirement.Binding.CommandID)
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossy, err := ssopg.NewProviderService(lossPool, x.config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossy, err = lossy.ForOrganization(x.request.CredentialReference.Context().OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	lossy = selectSSOOIDCAcknowledgement(t, nativeProviderDeletionService(t, lossy, false))
	lost, err := lossy.ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID, failed)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Acknowledgement.Valid() {
		t.Fatal("lost real SSO consumer COMMIT exposed provisional signed acknowledgement or lost recovery identity", err)
	}
	reconstruct := func() *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.config, f.auth("org-test-basic", "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		base, err = base.ForOrganization(x.request.CredentialReference.Context().OrganizationID)
		if err != nil {
			t.Fatal(err)
		}
		return selectSSOOIDCAcknowledgement(t, nativeProviderDeletionService(t, base, false))
	}
	result, err := reconstruct().ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID, failed)
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Binding != lost.Command.Binding || result.Command.Feature == nil || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 || !result.Acknowledgement.Valid() {
		t.Fatal("reconstructed native owner failed to recover its original signed SSO application", err)
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, nativeSCIMOrganizationConsumerKey(t))
	if err != nil {
		t.Fatal("independently authenticate canonical SSO wire returned by the public owner", err)
	}
	var event string
	var schema, contract uint32
	var fingerprint, consumerRow []byte
	var at time.Time
	var exact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.trigger_event_id,c.trigger_schema_version,u.contract_version,u.contract_fingerprint,u.applied_at,to_jsonb(u),
 u.state='applied' AND u.applied_command_id=$2
 AND EXISTS(SELECT 1 FROM jsonb_each_text(to_jsonb(u)) e WHERE e.value=$3)
 AND (SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id<>'sso')
 FROM sso_providers.provider_deletion_consumers u JOIN sso_providers.provider_deletion_cascades c USING(cascade_id,generation)
 WHERE u.cascade_id=$1 AND u.generation=1 AND u.consumer_id='sso'`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID)), "\\x"+hex.EncodeToString(wire)).Scan(&event, &schema, &contract, &fingerprint, &at, &consumerRow, &exact); err != nil || !exact {
		t.Fatal("only the exact admitted SSO row must retain the original canonical signed proof", err)
	}
	wantContract := sha256.Sum256([]byte("fixture-contract-sso"))
	record := verified.Record()
	if contract != 1 || !bytes.Equal(fingerprint, wantContract[:]) || record.ContractVersion != contract || record.ConsumerID != "sso" || record.CascadeID != identity.CascadeID(c.CascadeID) || record.Generation != c.Generation || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventID != event || record.EventSchemaMajor != uint16(schema) || record.EventSchemaMinor != 0 || record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" || record.EvidenceKeyVersion != 7 || record.OccurredAtMicroseconds != at.UnixMicro() {
		t.Fatal("signed SSO proof lost original event, contract, exact scope or initial application versions")
	}
	for range 2 {
		replay, err := reconstruct().ApplyProviderDeletionSSOOIDCAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID, failed)
		replayed, wireErr := replay.Acknowledgement.MarshalBinary()
		if err != nil || wireErr != nil || !reflect.DeepEqual(replay, result) || !bytes.Equal(replayed, wire) {
			t.Fatal("same-input reconstructed replay changed original command or signed SSO wire", err, wireErr)
		}
	}
	assertRejected(denied, x.provider, c.CascadeID, c.Generation, rotation, retirement.Binding.CommandID)
	if ssoOIDCAcknowledgementPreserved(t, x, c.CascadeID, retirement.Binding.CommandID) != preserved {
		t.Fatal("SSO-only application or replay changed rotation history, sibling custody, another consumer or pending aggregate")
	}
	var rowAfter []byte
	var once bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(u),
 (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$2)
 AND (SELECT count(*)=1 FROM public.identity_outbox_bindings WHERE command_id=$2)
 FROM sso_providers.provider_deletion_consumers u WHERE cascade_id=$1 AND consumer_id='sso'`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))).Scan(&rowAfter, &once); err != nil || !once || !bytes.Equal(rowAfter, consumerRow) {
		t.Fatal("replay or denied disclosure changed immutable SSO evidence or duplicated native effects", err)
	}
}
