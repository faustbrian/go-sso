//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

func exerciseDirectoryDeletionVerifierDelivery(t *testing.T, x managedDirectoryDeletionFixture,
	service *scimpostgres.ManagedConnectionService, deletion scimpostgres.ConnectionDeletionBulkScope,
) {
	t.Helper()
	f := x.provider.f
	for _, source := range []migrations.Source{
		scimpostgres.ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 707},
		scimpostgres.ConnectionDeletionHoldDecisionMigrationSource{Version: 708},
		scimpostgres.ConnectionDeletionVerifierDispositionMigrationSource{Version: 709, ValidationVersion: 710},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load the native audit, hold and verifier disposition migrations", err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the native audit, hold and verifier disposition schema", err)
			}
		}
	}
	var actor string
	var originalProtected bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id,
 j.state='committed' AND j.purpose='identity.scim.connection-delete'
 AND d.aggregate_version=$3 AND d.trigger_event_id=$4 AND d.state='pending'
 AND a.event_index=0 AND a.retention_policy_version=1 AND a.canonical_sha256=r.canonical_sha256
 AND r.action='identity.scim.delete_connection' AND r.outcome=1
 AND r.subject_type='scim_connection' AND r.subject_id=d.connection_id AND r.tenant_id=d.tenant_id
 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'
 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=d.command_id
 AND e.id=d.trigger_event_id AND e.topic='scim_connection.deletion_requested.v1'
 FROM scim.connection_delete_cascades d
 JOIN identity.commands j ON j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 JOIN audit.identity_command_bindings a ON a.command_id=j.command_id AND a.tenant_id=d.tenant_id
 JOIN audit.records r ON r.record_id=a.event_id
 JOIN public.identity_outbox_bindings o ON o.command_id=j.command_id
 JOIN public.outbox_messages e ON e.id=o.effect_id
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(deletion.CascadeID), deletion.Generation,
		deletion.AggregateVersion, deletion.TriggerEventID).Scan(&actor, &originalProtected); err != nil || !originalProtected || actor == "" {
		t.Fatal("the genuine managed deletion lacks its original committed command, protected audit or exact trigger", err)
	}
	auditKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(23, [32]byte{0x49, 0x65, 0x28})
	if err != nil {
		t.Fatal(err)
	}
	auditOwner, err := service.WithConnectionDeletionAuditAcknowledgements(23,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{23: auditKey})
	if err != nil {
		t.Fatal("select the original-audit consumer with its dedicated signer", err)
	}
	auditRequestKey := directoryGenerationKey(t, "directory-deletion-verifier-original-audit")
	auditAccepted, err := auditOwner.AcknowledgeConnectionDeletionAudit(f.ctx, x.admin,
		scimpostgres.ConnectionDeletionAuditScope(deletion), auditRequestKey)
	if err != nil || auditAccepted.CommandID == "" || !auditAccepted.Acknowledgement.Valid() {
		t.Fatal("acknowledge the actual retained original audit after genuine SSO and organization acceptance", err)
	}
	auditRecord := auditAccepted.Acknowledgement.Record()
	wantAuditRecord := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(deletion.CascadeID), Generation: deletion.Generation, ConsumerID: "audit", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: deletion.TriggerEventID,
		EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		EvidenceKeyVersion: 23, OccurredAtMicroseconds: auditRecord.OccurredAtMicroseconds, Digest: auditRecord.Digest,
	}
	if auditRecord != wantAuditRecord || auditRecord.Digest == ([32]byte{}) || auditRecord.OccurredAtMicroseconds <= 0 {
		t.Fatal("native audit acceptance lost the original cascade, trigger, consumer or dedicated evidence key")
	}
	auditWire, err := auditAccepted.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(auditWire)
	parsedAudit, err := identity.ParseLifecycleAcknowledgementV1(auditWire, auditKey)
	if err != nil || parsedAudit.Record() != auditRecord {
		t.Fatal("the actual audit owner's acknowledgement did not authenticate under its dedicated signer", err)
	}
	var originalAuditAccepted bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.applied_command_id=$3 AND a.acknowledgement=$4
 AND a.key_version=$5 AND (extract(epoch FROM a.occurred_at)*1000000)::bigint=$6
 AND (SELECT count(*) FROM scim.connection_delete_audit_acknowledgements)=1
 AND (SELECT count(*) FROM identity.commands j WHERE j.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND j.state='committed' AND j.purpose='identity.scim.connection-delete.audit-ack')=1
 AND (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND r.action='identity.scim.connection-delete.audit-ack' AND r.outcome=1)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND e.topic='scim.connection_deletion_audit.acknowledged.v1')=1
 FROM scim.connection_delete_audit_acknowledgements a WHERE a.cascade_id=$1 AND a.generation=$2`,
		string(deletion.CascadeID), deletion.Generation, string(auditAccepted.CommandID), auditWire,
		auditRecord.EvidenceKeyVersion, auditRecord.OccurredAtMicroseconds).Scan(&originalAuditAccepted); err != nil || !originalAuditAccepted {
		t.Fatal("native audit acceptance did not retain one original signed checkpoint with its own command, audit and event", err)
	}

	privacyRevision := uint64(0)
	privacyState := scimpostgres.ConnectionDeletionHoldHeld
	privacy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionPrivacyAdministrator &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(privacyRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-state", string(privacyState)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-reason", "retention-review")
	})
	holdOwner, err := auditOwner.WithConnectionDeletionHoldDecisions(privacy)
	if err != nil {
		t.Fatal("select dedicated privacy-administrator ownership for exact native hold decisions", err)
	}
	held, err := holdOwner.RecordConnectionDeletionHold(f.ctx, x.admin, scimpostgres.ConnectionDeletionHoldRequest{
		Scope: deletion, ExpectedRevision: privacyRevision, State: privacyState,
		AuthorityRef: "directory-verifier-retention-review", ReasonCode: "retention-review",
	}, directoryGenerationKey(t, "directory-deletion-verifier-held"))
	if err != nil || held.CommandID == "" || held.Revision != 1 || held.State != scimpostgres.ConnectionDeletionHoldHeld {
		t.Fatal("record an explicit native held decision without removing the stored verifier", err)
	}
	verifierRevision := held.Revision
	verifierPolicy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionVerifierDispositionPermission &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(verifierRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "credential-verifier")
	})
	verifierOwner, err := holdOwner.WithConnectionDeletionVerifierDisposition(verifierPolicy)
	if err != nil {
		t.Fatal("select separate exact material-and-hold-revision verifier authority", err)
	}
	heldState := directoryDeletionVerifierDeliveryState(t, x, deletion)
	if !heldState.present || !heldState.pending || heldState.verifierDigest == "" {
		t.Fatal("the held original pending connection did not retain its stored verifier")
	}
	denied, err := verifierOwner.DisposeConnectionDeletionVerifier(f.ctx, x.admin,
		scimpostgres.ConnectionDeletionVerifierDispositionRequest{Scope: deletion, HoldRevision: held.Revision},
		directoryGenerationKey(t, "directory-deletion-verifier-refuse-held"))
	if err == nil || denied != (scimpostgres.ConnectionDeletionVerifierDispositionResult{}) {
		t.Fatal("a current native held decision permitted stored-verifier disposal", err)
	}
	afterHeld := directoryDeletionVerifierDeliveryState(t, x, deletion)
	if !afterHeld.present || !afterHeld.pending || afterHeld.verifierDigest != heldState.verifierDigest || afterHeld.retained != heldState.retained {
		t.Fatal("refused held disposal changed stored verifier, retained native checkpoints or local and sibling state")
	}
	assertDirectoryDeletionVerifierDeliveryEffects(t, x, deletion, scimpostgres.ConnectionDeletionVerifierDispositionResult{}, 0)
	privacyRevision, privacyState = held.Revision, scimpostgres.ConnectionDeletionHoldClear
	cleared, err := holdOwner.RecordConnectionDeletionHold(f.ctx, x.admin, scimpostgres.ConnectionDeletionHoldRequest{
		Scope: deletion, ExpectedRevision: privacyRevision, State: privacyState,
		AuthorityRef: "directory-verifier-retention-review", ReasonCode: "retention-review",
	}, directoryGenerationKey(t, "directory-deletion-verifier-clear"))
	if err != nil || cleared.CommandID == "" || cleared.Revision != 2 || cleared.State != scimpostgres.ConnectionDeletionHoldClear {
		t.Fatal("record a current explicit native clear decision under separate privacy authority", err)
	}
	verifierRevision = cleared.Revision
	request := scimpostgres.ConnectionDeletionVerifierDispositionRequest{Scope: deletion, HoldRevision: cleared.Revision}
	withoutVerifierPolicy, err := holdOwner.DisposeConnectionDeletionVerifier(f.ctx, x.admin, request,
		directoryGenerationKey(t, "directory-deletion-verifier-no-dedicated-authority"))
	if !errors.As(err, new(identity.ForbiddenError)) || withoutVerifierPolicy != (scimpostgres.ConnectionDeletionVerifierDispositionResult{}) {
		t.Fatal("managed administration and privacy authority replaced separately selected verifier permission", err)
	}
	beforeDisposal := directoryDeletionVerifierDeliveryState(t, x, deletion)
	if !beforeDisposal.present || beforeDisposal.verifierDigest != heldState.verifierDigest || !beforeDisposal.pending {
		t.Fatal("the explicit clear decision removed or replaced the stored verifier before native disposition")
	}
	key := directoryGenerationKey(t, "directory-deletion-verifier-dispose-original")
	disposed, err := verifierOwner.DisposeConnectionDeletionVerifier(f.ctx, x.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == auditAccepted.CommandID ||
		disposed.CommandID == held.CommandID || disposed.CommandID == cleared.CommandID || disposed.HoldRevision != cleared.Revision {
		t.Fatal("dispose only the exact stored verifier after genuine native checkpoints and current explicit clear", err)
	}
	afterDisposal := directoryDeletionVerifierDeliveryState(t, x, deletion)
	if afterDisposal.present || afterDisposal.verifierDigest != "" || !afterDisposal.pending || afterDisposal.retained != beforeDisposal.retained {
		t.Fatal("stored-verifier disposition changed mappings, local memberships, provider, original checkpoints or sibling state")
	}
	assertDirectoryDeletionVerifierDeliveryEffects(t, x, deletion, disposed, 1)
	for range 2 {
		reconstructed, err := holdOwner.WithConnectionDeletionVerifierDisposition(verifierPolicy)
		if err != nil {
			t.Fatal("reconstruct the native verifier owner with the same exact independent policy", err)
		}
		replayed, err := reconstructed.DisposeConnectionDeletionVerifier(f.ctx, x.admin, request, key)
		if err != nil || replayed != disposed {
			t.Fatal("exact native verifier replay did not return the original command and clear revision", err)
		}
		if directoryDeletionVerifierDeliveryState(t, x, deletion) != afterDisposal {
			t.Fatal("native verifier replay repeated disposal or changed original checkpoints, native history, local authority or siblings")
		}
		assertDirectoryDeletionVerifierDeliveryEffects(t, x, deletion, disposed, 1)
	}
	if response, err := service.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.UserList, Credential: x.sibling.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("disposing one retired verifier removed an unrelated sibling's original live bearer authority", err)
	}
	if directoryDeletionVerifierDeliveryState(t, x, deletion) != afterDisposal {
		t.Fatal("observing the live sibling changed retained verifier-disposition state")
	}
	exerciseDirectoryDeletionMappingDelivery(t, x, verifierOwner, deletion, cleared.Revision)
}

func directoryDeletionVerifierPolicyScope(d authorization.DecisionContext, scope scimpostgres.ConnectionDeletionBulkScope, actor string) bool {
	request := d.Request
	return request.Tenant == authorization.TenantID(scope.Connection.TenantID) &&
		request.Subject.Kind == authorization.SubjectUser && request.Subject.ID == authorization.SubjectID(actor) &&
		request.Resource.Type == "scim_connection" && request.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.organization", string(scope.Connection.OrganizationID)) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.provider", string(scope.Connection.ProviderID)) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.cascade-id", string(scope.CascadeID)) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(scope.Generation, 10)) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(scope.AggregateVersion, 10)) &&
		directoryDeletionVerifierPolicyAttribute(request.Resource.Attributes, "scim.trigger-event", scope.TriggerEventID)
}

func directoryDeletionVerifierPolicyAttribute(attributes authorization.Attributes, name authorization.AttributeName, want string) bool {
	value, ok := attributes[name].String()
	return ok && value == want
}

type directoryDeletionVerifierState struct {
	retained, nativeHistory, verifierDigest string
	present, pending                        bool
}

func directoryDeletionVerifierDeliveryState(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope,
) directoryDeletionVerifierState {
	t.Helper()
	var state directoryDeletionVerifierState
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH original AS (
 SELECT decode(translate(command_id,'-_','+/')||'==','base64') AS command
 FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)
 SELECT encode(sha256(convert_to(jsonb_build_object(
 'connections',(SELECT jsonb_agg(CASE WHEN c.tenant_id=$3 AND c.connection_id=$4 THEN to_jsonb(c)-'credential_digest' ELSE to_jsonb(c) END
  ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'holds',(SELECT jsonb_agg(to_jsonb(h) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_hold_decisions h),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,resource_id) FROM scim.groups g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'teams',(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM organization.teams t),
 'team_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.team_memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g),
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text) FROM sso_providers.providers p),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM sso_providers.credentials c),
 'retirements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM sso_providers.directory_sync_source_retirements r),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM sso_providers.directory_sync_generations g),
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c),
 'bulk',(SELECT jsonb_agg(to_jsonb(p) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_bulk_progress p),
 'sso_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_sso_acknowledgements a),
 'organization_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a),
 'audit_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a),
 'original_command',(SELECT to_jsonb(c) FROM identity.commands c JOIN original o ON c.command_id=o.command),
 'original_audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id) FROM audit.records a
  JOIN audit.identity_command_bindings b ON b.event_id=a.record_id JOIN original o ON b.command_id=o.command),
 'original_outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM public.outbox_messages e
  JOIN public.identity_outbox_bindings b ON b.effect_id=e.id JOIN original o ON b.command_id=o.command))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.request_key_mappings k),
 'audit_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a),
 'outbox_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b),
 'outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e),
 'dispositions',(SELECT jsonb_agg(to_jsonb(v) ORDER BY cascade_id,generation) FROM scim.connection_delete_verifier_dispositions v))::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(c.credential_digest),'hex'),''),c.credential_digest IS NOT NULL,
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending'
 FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation,
		string(scope.Connection.TenantID), string(scope.Connection.ProviderConnectionID)).
		Scan(&state.retained, &state.nativeHistory, &state.verifierDigest, &state.present, &state.pending); err != nil {
		t.Fatal("observe database-side preservation digests and exact pending verifier presence without disclosing stored material", err)
	}
	return state
}

func assertDirectoryDeletionVerifierDeliveryEffects(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, want scimpostgres.ConnectionDeletionVerifierDispositionResult, count int,
) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_verifier_dispositions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-verifier' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-verifier' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_verifier.disposed.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != count || commands != count || audits != count || events != count {
		t.Fatal("verifier disposition did not retain exactly the expected native checkpoint, command, successful audit and event", err)
	}
	if count == 0 {
		return
	}
	var exact bool
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT v.command_id=$3 AND v.hold_revision=$4
 AND EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.dispose-verifier')
 AND EXISTS(SELECT 1 FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-verifier' AND a.outcome=1)
 AND EXISTS(SELECT 1 FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_verifier.disposed.v1')
 FROM scim.connection_delete_verifier_dispositions v WHERE v.cascade_id=$1 AND v.generation=$2`,
		string(scope.CascadeID), scope.Generation, string(want.CommandID), want.HoldRevision).Scan(&exact); err != nil || !exact {
		t.Fatal("stored verifier disposition lost its exact original command, clear revision or native effect bindings", err)
	}
}
