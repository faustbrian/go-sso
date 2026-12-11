//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

func exerciseDirectoryDeletionMappingDelivery(t *testing.T, x managedDirectoryDeletionFixture,
	service *scimpostgres.ManagedConnectionService, deletion scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) {
	t.Helper()
	f := x.provider.f
	steps, err := (scimpostgres.ConnectionDeletionMappingDispositionMigrationSource{Version: 711}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the native managed-mapping disposition migration", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the native managed-mapping disposition schema", err)
	}
	before := directoryDeletionMappingDeliveryState(t, x, deletion, clearRevision)
	if !before.mappingsPresent || before.mappingDigest == "" || before.verifierPresent || !before.pending || !before.currentClear {
		t.Fatal("mapping delivery requires actual target mappings, an already removed verifier and the exact pending current clear decision")
	}
	request := scimpostgres.ConnectionDeletionMappingDispositionRequest{Scope: deletion, HoldRevision: clearRevision}
	beforeMissingAuthority := directoryDeletionVerifierDeliveryState(t, x, deletion)
	denied, err := service.DisposeConnectionDeletionMappings(f.ctx, x.admin, request,
		directoryGenerationKey(t, "directory-deletion-mappings-no-dedicated-authority"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (scimpostgres.ConnectionDeletionMappingDispositionResult{}) {
		t.Fatal("managed administration, privacy and verifier authority replaced independent mapping-disposition permission", err)
	}
	if directoryDeletionMappingDeliveryState(t, x, deletion, clearRevision) != before ||
		directoryDeletionVerifierDeliveryState(t, x, deletion) != beforeMissingAuthority {
		t.Fatal("missing mapping authority changed stored mappings, native history, local state or sibling authority")
	}
	assertDirectoryDeletionMappingDeliveryEffects(t, x, deletion, scimpostgres.ConnectionDeletionMappingDispositionResult{}, 0)
	var actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id
 FROM scim.connection_delete_cascades d
 JOIN audit.identity_command_bindings b ON b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
 JOIN audit.records r ON r.record_id=b.event_id AND r.tenant_id=d.tenant_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND r.action='identity.scim.delete_connection' AND r.outcome=1`,
		string(deletion.CascadeID), deletion.Generation).Scan(&actor); err != nil || actor == "" {
		t.Fatal("retain the genuine original administrator for independently selected mapping authority", err)
	}
	mappingPolicy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionMappingDispositionPermission &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clearRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "provisioning-mappings")
	})
	mappingOwner, err := service.WithConnectionDeletionMappingDisposition(mappingPolicy)
	if err != nil {
		t.Fatal("select independent exact-scope, exact-material mapping-disposition authority", err)
	}
	key := directoryGenerationKey(t, "directory-deletion-mappings-dispose-original")
	disposed, err := mappingOwner.DisposeConnectionDeletionMappings(f.ctx, x.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.HoldRevision != clearRevision {
		t.Fatal("dispose only actual target provisioning mappings under the current explicit native clear decision", err)
	}
	after := directoryDeletionMappingDeliveryState(t, x, deletion, clearRevision)
	if after.mappingsPresent || after.mappingDigest != "" || after.verifierPresent || !after.pending || !after.currentClear || after.retained != before.retained {
		t.Fatal("mapping disposition changed local authority, provider, original checkpoints, removed verifier or live sibling state")
	}
	assertDirectoryDeletionMappingDeliveryEffects(t, x, deletion, disposed, 1)
	stableNative := directoryDeletionVerifierDeliveryState(t, x, deletion)
	for range 2 {
		reconstructed, err := service.WithConnectionDeletionMappingDisposition(mappingPolicy)
		if err != nil {
			t.Fatal("reconstruct the native mapping owner with its independently selected exact policy", err)
		}
		replayed, err := reconstructed.DisposeConnectionDeletionMappings(f.ctx, x.admin, request, key)
		if err != nil || replayed != disposed {
			t.Fatal("exact mapping replay replaced the original command or clear revision", err)
		}
		if directoryDeletionMappingDeliveryState(t, x, deletion, clearRevision) != after ||
			directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
			t.Fatal("mapping replay repeated effects or changed retained proofs, local authority, removed verifier or sibling state")
		}
		assertDirectoryDeletionMappingDeliveryEffects(t, x, deletion, disposed, 1)
	}
	view, err := mappingOwner.ConnectionGet(f.ctx, scimpostgres.ConnectionGetRequest{
		Authentication: x.admin, ConnectionID: deletion.Connection.ProviderConnectionID,
	})
	if err != nil || view.Scope() != deletion.Connection || view.Version() != deletion.AggregateVersion ||
		!view.MappingsDisposed() || len(view.Mappings().Entries()) != 0 || view.DeprovisionPolicy() != x.created.Connection.DeprovisionPolicy() {
		t.Fatal("native managed Get did not retain the original pending connection with explicitly disposed mappings", err)
	}
	if response, err := service.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.UserList, Credential: x.sibling.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("disposing one retired source's mappings removed its sibling's original live provisioning authority", err)
	}
	if directoryDeletionMappingDeliveryState(t, x, deletion, clearRevision) != after ||
		directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
		t.Fatal("reading disposed mappings or the live sibling changed retained native mapping disposition")
	}
	exerciseDirectoryDeletionExternalIDDelivery(t, x, mappingOwner, deletion, clearRevision)
}

type directoryDeletionMappingState struct {
	retained, checkpoint, mappingDigest                     string
	mappingsPresent, verifierPresent, pending, currentClear bool
}

func directoryDeletionMappingDeliveryState(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) directoryDeletionMappingState {
	t.Helper()
	var state directoryDeletionMappingState
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH original AS (
 SELECT decode(translate(command_id,'-_','+/')||'==','base64') AS command
 FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)
 SELECT encode(sha256(convert_to(jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(CASE WHEN m.tenant_id=$3 AND m.organization_id=$4 AND m.provider_id=$5 AND m.connection_id=$6
  THEN to_jsonb(m)-'mappings' ELSE to_jsonb(m) END ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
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
 'verifier_disposition',(SELECT jsonb_agg(to_jsonb(v) ORDER BY cascade_id,generation) FROM scim.connection_delete_verifier_dispositions v),
 'original_command',(SELECT to_jsonb(c) FROM identity.commands c JOIN original o ON c.command_id=o.command),
 'original_audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id) FROM audit.records a
  JOIN audit.identity_command_bindings b ON b.event_id=a.record_id JOIN original o ON b.command_id=o.command),
 'original_outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM public.outbox_messages e
  JOIN public.identity_outbox_bindings b ON b.effect_id=e.id JOIN original o ON b.command_id=o.command))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE((SELECT jsonb_agg(to_jsonb(v) ORDER BY cascade_id,generation)
  FROM scim.connection_delete_mapping_dispositions v),'[]'::jsonb)::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(m.mappings),'hex'),''),m.mappings IS NOT NULL,c.credential_digest IS NOT NULL,
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending',
 EXISTS(SELECT 1 FROM scim.connection_delete_hold_decisions h WHERE h.cascade_id=d.cascade_id AND h.generation=d.generation
  AND h.revision=$9 AND h.state='clear' AND NOT EXISTS(SELECT 1 FROM scim.connection_delete_hold_decisions newer
   WHERE newer.cascade_id=h.cascade_id AND newer.generation=h.generation AND newer.revision>h.revision))
 FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2 AND d.tenant_id=$3 AND d.organization_id=$4 AND d.provider_id=$5 AND d.connection_id=$6
 AND d.aggregate_version=$7 AND d.trigger_event_id=$8`, string(scope.CascadeID), scope.Generation,
		string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID),
		string(scope.Connection.ProviderConnectionID), scope.AggregateVersion, scope.TriggerEventID, clearRevision).
		Scan(&state.retained, &state.checkpoint, &state.mappingDigest, &state.mappingsPresent, &state.verifierPresent, &state.pending, &state.currentClear); err != nil {
		t.Fatal("observe only database-side target mapping presence, exact clear fence and preservation digests", err)
	}
	return state
}

func assertDirectoryDeletionMappingDeliveryEffects(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, want scimpostgres.ConnectionDeletionMappingDispositionResult, count int,
) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_mapping_dispositions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-mappings' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-mappings' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_mappings.disposed.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != count || commands != count || audits != count || events != count {
		t.Fatal("mapping disposition did not retain exactly the expected native checkpoint, command, successful audit and event", err)
	}
	if count == 0 {
		return
	}
	var exact bool
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT v.command_id=$3 AND v.hold_revision=$4
 AND v.disposed_at IS NOT NULL AND v.disposed_at<=clock_timestamp()
 AND EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.dispose-mappings')
 AND EXISTS(SELECT 1 FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-mappings' AND a.outcome=1)
 AND EXISTS(SELECT 1 FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(v.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_mappings.disposed.v1')
 FROM scim.connection_delete_mapping_dispositions v WHERE v.cascade_id=$1 AND v.generation=$2`,
		string(scope.CascadeID), scope.Generation, string(want.CommandID), want.HoldRevision).Scan(&exact); err != nil || !exact {
		t.Fatal("stored mapping disposition lost its exact original command, clear revision, occurrence or native effect bindings", err)
	}
}
