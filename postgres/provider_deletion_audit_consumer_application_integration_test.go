//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionAuditConsumerApplication(t *testing.T) {
	x, provider := newNativeProviderDeletionFixture(t)
	f, ctx, tenant := x.f, x.f.ctx, x.proof.TenantID
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 870, ValidationVersion: 871})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 872, ValidationVersion: 873})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 874, ValidationVersion: 875})

	const auditOperator = "audit-admin"
	f.seedUser(t, tenant, auditOperator)
	var versionText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2`, tenant, x.proof.OrganizationID).Scan(&versionText); err != nil {
		t.Fatal("read current organization authority before adding another administrator", err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(tenant), auditOperator, organization.RoleAdministrator, version)
	var currentAdministrator bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.memberships
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND role=$4 AND state='active')`,
		tenant, x.proof.OrganizationID, auditOperator, string(organization.RoleAdministrator)).Scan(&currentAdministrator); err != nil || !currentAdministrator {
		t.Fatal("the audit operator must have genuine current organization membership", err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x84, 0x29})
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderDeletionAuditAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	}
	selectService := func(base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
		t.Helper()
		selected := nativeProviderDeletionService(t, base, deny)
		selected, err := selected.WithProviderDeletionAuditAcknowledgement(config)
		if err != nil {
			t.Fatal("select the audit owner's original-deletion receipt", err)
		}
		selected, err = selected.WithProviderDeletionAuditConsumerApplication()
		if err != nil {
			t.Fatal("select provider-owner application of only the audit receipt", err)
		}
		return selected
	}
	owner := selectService(x.base, false)
	deleted, err := owner.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending || deleted.Cascade.Generation != 1 {
		t.Fatal("commit the real held provider deletion and original nine-consumer generation", err)
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	var originalCommand, trigger string
	var originalBindingWire, contractFingerprint []byte
	var contractVersion, triggerSchema int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT c.command_id,c.trigger_event_id,c.trigger_schema_version,
 e.binding,u.contract_version,u.contract_fingerprint
 FROM sso_providers.provider_deletion_cascades c
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE c.cascade_id=$1 AND c.generation=1 AND u.consumer_id='audit'
 AND e.tenant_id=$2 AND e.organization_id=$3 AND e.provider_id=$4`,
		rawCascade, tenant, x.proof.OrganizationID, provider).
		Scan(&originalCommand, &trigger, &triggerSchema, &originalBindingWire, &contractVersion, &contractFingerprint); err != nil {
		t.Fatal("retain the actual original deletion lineage and frozen audit contract", err)
	}
	defer clear(originalBindingWire)
	defer clear(contractFingerprint)
	var original identity.CommandBinding
	wantContract := sha256.Sum256([]byte("fixture-contract-audit"))
	if json.Unmarshal(originalBindingWire, &original) != nil || original.CommandID != identity.CommandID(originalCommand) ||
		original.UserID != "owner" || original.OperationID != "identity.sso.provider.delete" ||
		original.RecordID != string(provider) || contractVersion != 1 || !bytes.Equal(contractFingerprint, wantContract[:]) || triggerSchema != 1 {
		t.Fatal("the receipt must be derived from the real deleting owner and exact admitted audit contract")
	}
	rawOriginal := nativeSAMLRetirementIDBytes(t, originalCommand)
	defer clear(rawOriginal)
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$2),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$3),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$3 AND u.consumer_id<>'audit'),
 'original_effect',(SELECT to_jsonb(e) FROM sso_providers.command_effects e WHERE e.command_id=$4),
 'original_command',(SELECT to_jsonb(j) FROM identity.commands j WHERE j.command_id=$5),
 'original_audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.action) FROM audit.records a WHERE a.tenant_id=$1 AND a.action='identity.sso.provider.delete' AND a.outcome=1),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1))`,
			tenant, provider, rawCascade, originalCommand, rawOriginal).Scan(&state); err != nil {
			t.Fatal("observe original deletion, session custody and the eight independent sibling consumers", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		after := readPreserved()
		defer clear(after)
		if !bytes.Equal(preserved, after) {
			t.Fatal("audit acknowledgement or application changed original deletion lineage, sibling consumers or sessions")
		}
		var isolated bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL)
  FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id<>'audit')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$2 AND action='identity.sso.provider.delete' AND outcome=1)
 AND (SELECT NOT enabled AND deletion_legal_hold AND metadata_version=4 AND deletion_cascade_id=$1
  FROM sso_providers.providers WHERE tenant_id=$2 AND provider_id=$3)
 AND (SELECT state='pending' AND legal_hold AND legal_hold_version=2 FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND to_regclass('sso_providers.provider_deletion_session_cache_progress') IS NULL
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic IN
 ('enterprise_provider.deleted.v1','sso.provider_session_cache.applied.v1'))`,
			rawCascade, tenant, provider).Scan(&isolated); err != nil || !isolated {
			t.Fatal("only audit may settle; the held provider stays denied and pending without a session-cache dependency or effect", err)
		}
		assertRoute(t, x, newProviderRouter(t, x, 4), x.proof.Domain, provider, "", sso.ErrForbidden)
	}
	reconstruct := func() *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.config, f.auth(string(tenant), auditOperator), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		base, err = base.ForOrganization(string(x.proof.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		return selectService(base, false)
	}
	admin := reconstruct()
	assertAuditPending := func() {
		t.Helper()
		var pending bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state='pending' AND applied_command_id IS NULL AND applied_at IS NULL
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='audit'`, rawCascade).Scan(&pending); err != nil || !pending {
			t.Fatal("a signed receipt alone must not apply its provider-owner consumer row", err)
		}
		assertPreserved()
	}
	if result, err := admin.ApplyProviderDeletionAuditAcknowledgement(ctx, provider, deleted.Cascade.CascadeID, 1, ""); !errors.Is(err, sso.ErrConflict) ||
		!reflect.DeepEqual(result, ssopg.ProviderDeletionAuditConsumerApplicationResult{}) {
		t.Fatal("without the real signed audit receipt the provider owner must refuse application", err)
	}
	assertAuditPending()
	denied := selectService(x.base, true)
	assertDenied := func() {
		t.Helper()
		if result, err := denied.AcknowledgeProviderDeletionAudit(ctx, provider, deleted.Cascade.CascadeID, 1, ""); !errors.Is(err, sso.ErrForbidden) ||
			!reflect.DeepEqual(result, ssopg.ProviderDeletionAuditAcknowledgementResult{}) {
			t.Fatal("current deletion authorization must gate audit receipt creation and recovery", err)
		}
		if result, err := denied.ApplyProviderDeletionAuditAcknowledgement(ctx, provider, deleted.Cascade.CascadeID, 1, ""); !errors.Is(err, sso.ErrForbidden) ||
			!reflect.DeepEqual(result, ssopg.ProviderDeletionAuditConsumerApplicationResult{}) {
			t.Fatal("a retained signed audit receipt must not replace current owner authorization", err)
		}
		assertPreserved()
	}
	assertDenied()
	assertScopeDenied := func() {
		t.Helper()
		for _, scope := range []struct {
			provider   sso.ProviderID
			cascade    organization.CascadeID
			generation uint64
		}{
			{"another-provider", deleted.Cascade.CascadeID, 1},
			{provider, organization.CascadeID(commandID(t)), 1},
			{provider, deleted.Cascade.CascadeID, 2},
		} {
			if result, err := admin.AcknowledgeProviderDeletionAudit(ctx, scope.provider, scope.cascade, scope.generation, ""); !errors.Is(err, sso.ErrForbidden) ||
				!reflect.DeepEqual(result, ssopg.ProviderDeletionAuditAcknowledgementResult{}) {
				t.Fatal("another provider, cascade or generation must not create or disclose an audit receipt", err)
			}
			if result, err := admin.ApplyProviderDeletionAuditAcknowledgement(ctx, scope.provider, scope.cascade, scope.generation, ""); !errors.Is(err, sso.ErrForbidden) ||
				!reflect.DeepEqual(result, ssopg.ProviderDeletionAuditConsumerApplicationResult{}) {
				t.Fatal("another provider, cascade or generation must not apply this audit receipt", err)
			}
			assertPreserved()
		}
	}
	assertScopeDenied()
	assertAuditPending()

	var before time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	lossPool, fault := providerLossPool(t, f, "INSERT INTO audit.sso_provider_deletion_acknowledgements")
	lossBase, err := ssopg.NewProviderService(lossPool, x.config, f.auth(string(tenant), auditOperator), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossBase, err = lossBase.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectService(lossBase, false).AcknowledgeProviderDeletionAudit(ctx, provider, deleted.Cascade.CascadeID, 1, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Acknowledgement.Valid() {
		t.Fatal("losing the real audit COMMIT response must expose the original unknown command but no provisional acknowledgement", err)
	}
	rawAck := nativeSAMLRetirementIDBytes(t, string(unknown.CommandID))
	defer clear(rawAck)
	var retainedWire []byte
	var occurred, after time.Time
	var retained bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,clock_timestamp(),
 a.command_id=$4 AND a.original_command_id=$5 AND a.organization_id=$6 AND a.provider_id=$7
 AND octet_length(a.binding_digest)=32 AND a.key_version=7 AND j.state='committed'
 AND j.purpose='identity.sso.provider-deletion.audit-ack'
 AND (SELECT count(*)=1 FROM audit.sso_provider_deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1)
 FROM audit.sso_provider_deletion_acknowledgements a JOIN identity.commands j ON j.command_id=a.command_id AND j.tenant_id=a.tenant_id
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3`,
		tenant, rawCascade, deleted.Cascade.Generation, rawAck, rawOriginal, x.proof.OrganizationID, provider).
		Scan(&retainedWire, &occurred, &after, &retained); err != nil || !retained || occurred.Before(before) || occurred.After(after) {
		t.Fatal("the primary must already retain the exact committed audit receipt linked to the original deleting command", err)
	}
	defer clear(retainedWire)
	assertAuditPending()
	ack, err := reconstruct().AcknowledgeProviderDeletionAudit(ctx, provider, deleted.Cascade.CascadeID, 1, "")
	if err != nil || ack.Command.Validate() != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || ack.Command.Binding != lost.Command.Binding ||
		ack.Command.Binding.UserID != auditOperator || ack.Command.Binding.CommandID == original.CommandID ||
		ack.Command.Feature == nil || ack.Command.Feature.BeforeVersion != 0 || ack.Command.Feature.AfterVersion != 1 || !ack.Acknowledgement.Valid() {
		t.Fatal("a different currently authorized administrator must recover the exact original audit receipt command", err)
	}
	wire, err := ack.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(wire, retainedWire) {
		t.Fatal("recovery must return the original canonical retained bytes", err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal("independently authenticate audit's canonical receipt", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(deleted.Cascade.CascadeID) || record.Generation != 1 || record.ConsumerID != "audit" || record.ContractVersion != uint32(contractVersion) ||
		record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventID != trigger || record.EventSchemaMajor != uint16(triggerSchema) || record.EventSchemaMinor != 0 ||
		record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" ||
		record.EvidenceKeyVersion != 7 || record.OccurredAtMicroseconds != occurred.UnixMicro() {
		t.Fatal("the authenticated audit-only receipt must bind the original trigger, admitted contract, exact 1/1 checkpoint and database time")
	}
	assertAuditPending()
	assertDenied()
	assertScopeDenied()
	applyPool, applyFault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	applyBase, err := ssopg.NewProviderService(applyPool, x.config, f.auth(string(tenant), auditOperator), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	applyBase, err = applyBase.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lostApplication, err := selectService(applyBase, false).ApplyProviderDeletionAuditAcknowledgement(ctx, provider, deleted.Cascade.CascadeID, 1, "")
	var unknownApplication identity.UnknownCommitError
	if !applyFault.seen.Load() || !applyFault.lost.Load() || !errors.As(err, &unknownApplication) ||
		lostApplication.Command.Outcome != identity.CommitOutcomeUnknown || lostApplication.Command.Binding.CommandID != unknownApplication.CommandID ||
		lostApplication.AcknowledgementCommandID != "" || !lostApplication.AppliedAt.IsZero() {
		t.Fatal("an uncertain owner update must not return provisional application proof", err)
	}
	result, err := reconstruct().ApplyProviderDeletionAuditAcknowledgement(ctx, provider, deleted.Cascade.CascadeID, 1, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted ||
		result.Command.Binding != lostApplication.Command.Binding ||
		result.Command.Binding.OperationID != "identity.sso.provider-deletion.apply-audit-ack" || result.Command.Binding.UserID != auditOperator ||
		result.Command.Feature == nil || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 ||
		result.AcknowledgementCommandID != ack.Command.Binding.CommandID || result.Command.Binding.CommandID == ack.Command.Binding.CommandID || result.AppliedAt.IsZero() {
		t.Fatal("apply only audit's signed original-deletion receipt with a distinct committed provider-owner command", err)
	}
	rawApplied := nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))
	defer clear(rawApplied)
	var applied bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.state='applied' AND u.applied_command_id=$4 AND u.applied_at=$5
 AND u.session_ack_command_id IS NULL AND u.session_ack_digest IS NULL
 AND u.cache_acknowledgement IS NULL AND u.cache_ack_key_version IS NULL
 AND j.state='committed' AND j.purpose='identity.sso.provider-deletion.apply-audit-ack'
 AND a.command_id=$6 AND a.acknowledgement=$7 AND u.audit_ack_command_id=$6 AND u.audit_ack_digest=$8
 FROM sso_providers.provider_deletion_consumers u
 JOIN identity.commands j ON j.command_id=u.applied_command_id AND j.tenant_id=$1
 JOIN audit.sso_provider_deletion_acknowledgements a ON a.tenant_id=$1 AND a.cascade_id=u.cascade_id AND a.generation=u.generation
 WHERE u.cascade_id=$2 AND u.generation=$3 AND u.consumer_id='audit'`,
		tenant, rawCascade, deleted.Cascade.Generation, rawApplied, result.AppliedAt, rawAck, wire, record.Digest[:]).Scan(&applied); err != nil || !applied {
		t.Fatal("the exact audit row must retain its own committed application without session or cache proof", err)
	}
	assertPreserved()
	var exactEffects bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=2 FROM identity.commands WHERE tenant_id=$1 AND state='committed'
  AND purpose IN ('identity.sso.provider-deletion.audit-ack','identity.sso.provider-deletion.apply-audit-ack'))
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$1 AND outcome=1 AND action='identity.sso.provider-deletion.audit-ack')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$1 AND outcome=1 AND action='identity.sso.provider-deletion.apply-audit-ack')
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_audit.acknowledged.v1')
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_audit.applied.v1')`, tenant).Scan(&exactEffects); err != nil || !exactEffects {
		t.Fatal("lost-response recovery and owner application must each commit exactly one command, successful audit and lifecycle event", err)
	}
	readFinal := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$1),
 'receipt',(SELECT to_jsonb(a) FROM audit.sso_provider_deletion_acknowledgements a WHERE a.tenant_id=$2 AND a.cascade_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.tenant_id=$2 AND j.purpose IN ('identity.sso.provider-deletion.audit-ack','identity.sso.provider-deletion.apply-audit-ack')),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.action) FROM audit.records a WHERE a.tenant_id=$2 AND a.outcome=1 AND a.action IN ('identity.sso.provider-deletion.audit-ack','identity.sso.provider-deletion.apply-audit-ack')),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.topic) FROM outbox_messages e WHERE e.topic IN ('sso.provider_audit.acknowledged.v1','sso.provider_audit.applied.v1')))`,
			rawCascade, tenant).Scan(&state); err != nil {
			t.Fatal("observe stable audit receipt, owner application and successful effects", err)
		}
		return state
	}
	final := readFinal()
	defer clear(final)
	assertDenied()
	assertScopeDenied()
	for range 2 {
		replayed, err := reconstruct().AcknowledgeProviderDeletionAudit(ctx, provider, deleted.Cascade.CascadeID, 1, "")
		if err != nil || replayed.Command.Binding != ack.Command.Binding || !reflect.DeepEqual(replayed.Acknowledgement.Record(), record) {
			t.Fatal("audit acknowledgement replay after application must recover the exact original command and receipt", err)
		}
		reapplied, err := reconstruct().ApplyProviderDeletionAuditAcknowledgement(ctx, provider, deleted.Cascade.CascadeID, 1, "")
		if err != nil || !reflect.DeepEqual(reapplied, result) {
			t.Fatal("owner application replay must retain its exact original command, receipt reference and application time", err)
		}
		observed := readFinal()
		unchanged := bytes.Equal(final, observed)
		clear(observed)
		if !unchanged {
			t.Fatal("audit replay duplicated or replaced a receipt, owner application, native command, successful audit or event")
		}
		assertPreserved()
	}
}
