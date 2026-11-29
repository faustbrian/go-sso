//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionOrganizationConsumerApplication(t *testing.T) {
	fixture := newNativeProviderOrganizationRetirementFixture(t)
	x, f, cascade := fixture.x, fixture.x.f, fixture.deleted.Cascade
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 884, ValidationVersion: 885})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 886, ValidationVersion: 887})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 888, ValidationVersion: 889})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 890, ValidationVersion: 891})
	fixture.preserved = nativeProviderOrganizationPreservedState(t, fixture)
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x84, 0x53})
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderDeletionOrganizationAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	}
	selectService := func(base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
		t.Helper()
		service := nativeProviderDeletionService(t, base, deny)
		selected, err := service.WithProviderDeletionOrganizationConsumerApplication(config)
		if err != nil || selected == nil || selected == service {
			t.Fatal("select detached organization-only consumer application without session/cache runtime dependencies", err)
		}
		return selected
	}
	reconstruct := func(deny bool) *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.config, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		base, err = base.ForOrganization(string(x.proof.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		return selectService(base, deny)
	}
	service, denied := reconstruct(false), reconstruct(true)
	assertRejected := func(owner *ssopg.ProviderService, provider sso.ProviderID, id organization.CascadeID, generation uint64, want error) {
		t.Helper()
		before := providerOrganizationApplicationMutationState(t, f)
		out, err := owner.ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, provider, id, generation, "")
		if !errors.Is(err, want) || !reflect.DeepEqual(out, ssopg.ProviderDeletionOrganizationConsumerApplicationResult{}) {
			t.Fatal("missing proof, foreign scope or current policy denial must disclose no organization application", err)
		}
		if after := providerOrganizationApplicationMutationState(t, f); after != before {
			t.Fatal("rejected organization application reserved a command or changed durable state")
		}
	}
	assertScopeDenied := func() {
		t.Helper()
		for _, scope := range []struct {
			provider   sso.ProviderID
			cascade    organization.CascadeID
			generation uint64
		}{
			{"independent-provider", cascade.CascadeID, cascade.Generation},
			{fixture.provider, organization.CascadeID(commandID(t)), cascade.Generation},
			{fixture.provider, cascade.CascadeID, cascade.Generation + 1},
		} {
			assertRejected(service, scope.provider, scope.cascade, scope.generation, sso.ErrForbidden)
		}
	}
	assertRejected(service, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrConflict)
	assertRejected(denied, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrForbidden)
	assertScopeDenied()
	assertNativeProviderOrganizationRetirementState(t, fixture, 0, 0, false)

	retirer := reconstructProviderOrganizationRetirement(t, x, false)
	first, err := retirer.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
	if err != nil || first.Command.Outcome != identity.CommitOutcomeCommitted || first.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 1, Retired: 64}) {
		t.Fatal("commit a real partial organization retirement before asking for acknowledgement", err)
	}
	assertRejected(service, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrConflict)
	assertNativeProviderOrganizationRetirementState(t, fixture, 64, 1, false)
	terminal, err := retirer.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 1, "")
	if err != nil || terminal.Command.Validate() != nil || terminal.Command.Outcome != identity.CommitOutcomeCommitted || terminal.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 2, Retired: 1, Exhausted: true}) {
		t.Fatal("the exact second native batch must prove organization exhaustion", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 65, 2, true)
	preserved := providerOrganizationApplicationPreservedState(t, fixture)
	assertPreserved := func() {
		t.Helper()
		if after := providerOrganizationApplicationPreservedState(t, fixture); after != preserved {
			t.Fatal("organization application changed the held provider, original source history or eight independent consumers")
		}
		var isolated bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL)
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id<>'organization')
 AND (SELECT state='pending' AND legal_hold FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND to_regclass('sso_providers.provider_deletion_session_cache_progress') IS NULL
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`, rawCascade).Scan(&isolated); err != nil || !isolated {
			t.Fatal("organization-only closure must not require cache runtime state or terminalize the provider", err)
		}
	}
	assertPreserved()
	var before time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossBase, err := ssopg.NewProviderService(lossPool, x.config, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossBase, err = lossBase.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectService(lossBase, false).ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Acknowledgement.Valid() {
		t.Fatal("lost actual owner COMMIT acknowledgement must expose the original unknown command but no signed provisional proof", err)
	}
	rawApplied := nativeSAMLRetirementIDBytes(t, string(unknown.CommandID))
	rawTerminal := nativeSAMLRetirementIDBytes(t, string(terminal.Command.Binding.CommandID))
	var retainedWire, contractFingerprint []byte
	var keyVersion, contractVersion uint32
	var trigger string
	var triggerSchema uint16
	var appliedAt, after time.Time
	var retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT u.organization_acknowledgement,u.organization_ack_key_version,
 u.contract_version,u.contract_fingerprint,c.trigger_event_id,c.trigger_schema_version,u.applied_at,clock_timestamp(),
 u.state='applied' AND u.applied_command_id=$3 AND u.organization_ack_batch_command_id=$4
 AND u.session_ack_command_id IS NULL AND u.session_ack_digest IS NULL
 AND u.cache_acknowledgement IS NULL AND u.cache_ack_key_version IS NULL
 AND u.audit_ack_command_id IS NULL AND u.audit_ack_digest IS NULL
 AND j.state='committed' AND j.purpose='identity.sso.provider-deletion.apply-organization-ack'
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_organization.applied.v1')
 FROM sso_providers.provider_deletion_consumers u
 JOIN sso_providers.provider_deletion_cascades c ON (c.cascade_id,c.generation)=(u.cascade_id,u.generation)
 JOIN identity.commands j ON j.command_id=u.applied_command_id AND j.tenant_id=$2
 WHERE u.cascade_id=$1 AND u.generation=1 AND u.consumer_id='organization'`,
		rawCascade, string(x.proof.TenantID), rawApplied, rawTerminal).
		Scan(&retainedWire, &keyVersion, &contractVersion, &contractFingerprint, &trigger, &triggerSchema, &appliedAt, &after, &retained); err != nil || !retained || keyVersion != 7 || appliedAt.Before(before) || appliedAt.After(after) {
		t.Fatal("the primary must already retain one exact organization-only proof derived from the actual terminal batch", err)
	}
	wantContract := sha256.Sum256([]byte("fixture-contract-organization"))
	if contractVersion != 1 || !bytes.Equal(contractFingerprint, wantContract[:]) {
		t.Fatal("application changed the originally admitted organization contract")
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(retainedWire, key)
	if err != nil {
		t.Fatal("independently authenticate the canonical retained organization acknowledgement", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade.CascadeID) || record.Generation != cascade.Generation || record.ConsumerID != "organization" ||
		record.ContractVersion != contractVersion || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		record.EventID != trigger || record.EventSchemaMajor != triggerSchema || record.EventSchemaMinor != 0 ||
		record.CheckpointVersion != 2 || record.MutationVersion != 2 || record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" ||
		record.EvidenceKeyVersion != 7 || record.OccurredAtMicroseconds < before.UnixMicro() || record.OccurredAtMicroseconds > after.UnixMicro() {
		t.Fatal("the signed organization-only receipt must bind exact cascade, frozen contract, original trigger and actual 2/2 terminal proof")
	}
	assertPreserved()
	result, err := reconstruct(false).ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted ||
		result.Command.Binding != lost.Command.Binding || result.Command.Binding.CommandID == terminal.Command.Binding.CommandID ||
		result.Command.Feature == nil || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 || !result.Acknowledgement.Valid() {
		t.Fatal("a reconstructed provider owner must recover the original committed application, not create another command", err)
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(wire, retainedWire) {
		t.Fatal("owner recovery must return the original authenticated canonical bytes", err)
	}
	final := providerOrganizationApplicationMutationState(t, f)
	for range 2 {
		replay, err := reconstruct(false).ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(replay, result) {
			t.Fatal("exact application replay must preserve original command and signed acknowledgement", err)
		}
		assertRejected(denied, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrForbidden)
		assertScopeDenied()
		if observed := providerOrganizationApplicationMutationState(t, f); observed != final {
			t.Fatal("reconstruction or disclosure checks duplicated an application, successful audit or event")
		}
		assertPreserved()
	}
	var exactEffects bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider-deletion.apply-organization-ack' AND state='committed')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.apply-organization-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_organization.applied.v1')`, string(x.proof.TenantID)).Scan(&exactEffects); err != nil || !exactEffects {
		t.Fatal("lost-COMMIT recovery must leave exactly one owner command, successful audit and organization lifecycle event", err)
	}
}

func providerOrganizationApplicationMutationState(t *testing.T, f *orgFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j),
 'effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM sso_providers.command_effects e),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u),
 'progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_retirements p),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM outbox_messages e))::text`).Scan(&state); err != nil {
		t.Fatal("observe all native mutation boundaries around application admission and replay", err)
	}
	return state
}

func providerOrganizationApplicationPreservedState(t *testing.T, fixture nativeProviderOrganizationRetirementFixture) string {
	t.Helper()
	var state string
	if err := fixture.x.f.pool.Raw().QueryRow(fixture.x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE consumer_id<>'organization'),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g))::text`).Scan(&state); err != nil {
		t.Fatal("observe retained source history and independent consumer authorities", err)
	}
	return state + nativeProviderOrganizationHistoricalState(t, fixture.x.f)
}
