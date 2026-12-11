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

func exerciseDirectoryDeletionExternalIDDelivery(t *testing.T, x managedDirectoryDeletionFixture,
	service *scimpostgres.ManagedConnectionService, deletion scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) {
	t.Helper()
	f := x.provider.f
	steps, err := (scimpostgres.ConnectionDeletionExternalIDDispositionMigrationSource{Version: 712}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load native bounded external-ID disposition progress", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install native bounded external-ID disposition progress", err)
	}
	before := directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision)
	if !before.userLinked || !before.groupLinked || !before.siblingLinked || !before.pending || !before.predecessorsDisposed || !before.currentClear {
		t.Fatal("external-ID acceptance requires real scoped target and sibling links, actual native predecessors and the exact pending clear decision")
	}
	request := scimpostgres.ConnectionDeletionExternalIDDispositionRequest{Scope: deletion, HoldRevision: clearRevision}
	beforeMissingAuthority := directoryDeletionVerifierDeliveryState(t, x, deletion)
	denied, err := service.DisposeConnectionDeletionExternalIDs(f.ctx, x.admin, request,
		directoryGenerationKey(t, "directory-deletion-external-ids-no-dedicated-authority"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (scimpostgres.ConnectionDeletionExternalIDDispositionResult{}) {
		t.Fatal("other material permissions replaced independently selected current-external-ID authority", err)
	}
	if directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision) != before ||
		directoryDeletionVerifierDeliveryState(t, x, deletion) != beforeMissingAuthority {
		t.Fatal("missing external-ID authority changed native projections, prior proofs, history or sibling state")
	}
	var actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id
 FROM scim.connection_delete_cascades d
 JOIN audit.identity_command_bindings b ON b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
 JOIN audit.records r ON r.record_id=b.event_id AND r.tenant_id=d.tenant_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND r.action='identity.scim.delete_connection' AND r.outcome=1`,
		string(deletion.CascadeID), deletion.Generation).Scan(&actor); err != nil || actor == "" {
		t.Fatal("retain the genuine original administrator for independent external-ID authority", err)
	}
	externalIDPolicy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionExternalIDDispositionPermission &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clearRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "current-external-ids")
	})
	owner, err := service.WithConnectionDeletionExternalIDDisposition(externalIDPolicy)
	if err != nil {
		t.Fatal("select exact independent authority for current external-ID material", err)
	}
	var results []scimpostgres.ConnectionDeletionExternalIDDispositionResult
	var requests []scimpostgres.ConnectionDeletionExternalIDDispositionRequest
	var keys []identity.IdempotencyKey
	for phase, name := range []string{"users", "groups"} {
		key := directoryGenerationKey(t, "directory-deletion-external-ids-native-"+name)
		result, err := owner.DisposeConnectionDeletionExternalIDs(f.ctx, x.admin, request, key)
		if err != nil || result.CommandID == "" || result.Revision != request.ExpectedRevision+1 || result.HoldRevision != clearRevision ||
			result.Processed != 1 || result.Changed != 1 || result.Exhausted != (phase == 1) {
			t.Fatal("the native owner did not return one bounded real projection change in its original User-then-Group progression", err)
		}
		results, requests, keys = append(results, result), append(requests, request), append(keys, key)
		observed := directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision)
		groupMatchesPhase := observed.groupLinked
		if result.Exhausted {
			groupMatchesPhase = observed.groupCleared
		}
		if !observed.userCleared || !groupMatchesPhase ||
			!observed.siblingLinked || !observed.pending || !observed.predecessorsDisposed || !observed.currentClear || observed.retained != before.retained {
			t.Fatal("external-ID progression changed a local identity, group membership, sibling link, original proof or pending predecessor")
		}
		assertDirectoryDeletionExternalIDDeliveryEffects(t, x, deletion, results)
		request.ExpectedRevision = result.Revision
	}
	stable := directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision)
	stableNative := directoryDeletionVerifierDeliveryState(t, x, deletion)
	for i, original := range results {
		reconstructed, err := service.WithConnectionDeletionExternalIDDisposition(externalIDPolicy)
		if err != nil {
			t.Fatal("reconstruct the native external-ID owner with the same exact independent policy", err)
		}
		for range 2 {
			recovered, err := reconstructed.DisposeConnectionDeletionExternalIDs(f.ctx, x.admin, requests[i], keys[i])
			if err != nil || recovered != original {
				t.Fatal("same-key native recovery returned a later cursor or replaced the original committed page", err)
			}
			if directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision) != stable ||
				directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
				t.Fatal("exact external-ID page recovery repeated effects or changed retained proofs, local state or sibling authority")
			}
			assertDirectoryDeletionExternalIDDeliveryEffects(t, x, deletion, results)
		}
	}
	if response, err := service.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.UserList, Credential: x.sibling.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("retiring one source's current external IDs denied the unrelated sibling's original bearer", err)
	}
	if directoryDeletionExternalIDDeliveryState(t, x, deletion, clearRevision) != stable ||
		directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
		t.Fatal("observing the live sibling changed retained external-ID progression")
	}
	exerciseDirectoryDeletionBulkPreparationDelivery(t, x, owner, deletion, clearRevision)
}

type directoryDeletionExternalIDState struct {
	retained, progress                                                string
	userLinked, groupLinked, userCleared, groupCleared, siblingLinked bool
	pending, predecessorsDisposed, currentClear                       bool
}

func directoryDeletionExternalIDDeliveryState(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) directoryDeletionExternalIDState {
	t.Helper()
	var state directoryDeletionExternalIDState
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH original AS (
 SELECT decode(translate(command_id,'-_','+/')||'==','base64') AS command
 FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)
 SELECT encode(sha256(convert_to(jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'holds',(SELECT jsonb_agg(to_jsonb(h) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_hold_decisions h),
 'identities',(SELECT jsonb_agg(to_jsonb(i) ORDER BY tenant_id,user_id) FROM identity.users i),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'users',(SELECT jsonb_agg(CASE WHEN u.tenant_id=$3 AND u.organization_id=$4 AND u.provider_id=$5 AND u.connection_id=$6
  THEN (to_jsonb(u)-'resource'-'external_id')||jsonb_build_object('resource',convert_from(u.resource,'UTF8')::jsonb-'ExternalID')
  ELSE to_jsonb(u) END ORDER BY tenant_id,connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(CASE WHEN g.tenant_id=$3 AND g.organization_id=$4 AND g.provider_id=$5 AND g.connection_id=$6
  THEN (to_jsonb(g)-'resource')||jsonb_build_object('resource',convert_from(g.resource,'UTF8')::jsonb-'ExternalID')
  ELSE to_jsonb(g) END ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g),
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
 'mapping_disposition',(SELECT jsonb_agg(to_jsonb(m) ORDER BY cascade_id,generation) FROM scim.connection_delete_mapping_dispositions m),
 'original_command',(SELECT to_jsonb(c) FROM identity.commands c JOIN original o ON c.command_id=o.command),
 'original_audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id) FROM audit.records a
  JOIN audit.identity_command_bindings b ON b.event_id=a.record_id JOIN original o ON b.command_id=o.command),
 'original_outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM public.outbox_messages e
  JOIN public.identity_outbox_bindings b ON b.effect_id=e.id JOIN original o ON b.command_id=o.command))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY cascade_id,generation,revision)
  FROM scim.connection_delete_external_id_progress p),'[]'::jsonb)::text,'UTF8')),'hex'),
 u.external_id='managed-directory-external-user' AND convert_from(u.resource,'UTF8')::jsonb->>'ExternalID'='managed-directory-external-user',
 convert_from(g.resource,'UTF8')::jsonb->>'ExternalID'='managed-directory-external-group',
 u.external_id='' AND convert_from(u.resource,'UTF8')::jsonb->>'ExternalID'='',
 convert_from(g.resource,'UTF8')::jsonb->>'ExternalID'='',
 EXISTS(SELECT 1 FROM scim.users s JOIN identity.users i ON i.tenant_id=s.tenant_id AND i.user_id=s.user_id
  WHERE s.tenant_id=$3 AND s.organization_id=$4 AND s.provider_id=$5 AND s.connection_id=$9
  AND s.external_id='managed-directory-sibling-user' AND convert_from(s.resource,'UTF8')::jsonb->>'ExternalID'='managed-directory-sibling-user'),
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending',
 c.credential_digest IS NULL AND m.mappings IS NULL,
 EXISTS(SELECT 1 FROM scim.connection_delete_hold_decisions h WHERE h.cascade_id=d.cascade_id AND h.generation=d.generation
  AND h.revision=$10 AND h.state='clear' AND NOT EXISTS(SELECT 1 FROM scim.connection_delete_hold_decisions newer
   WHERE newer.cascade_id=h.cascade_id AND newer.generation=h.generation AND newer.revision>h.revision))
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.users u USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.groups g USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.users i ON i.tenant_id=u.tenant_id AND i.user_id=u.user_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND d.tenant_id=$3 AND d.organization_id=$4 AND d.provider_id=$5 AND d.connection_id=$6
 AND u.resource_id=$7 AND u.user_id=$7 AND g.resource_id=$8 AND d.aggregate_version=$11 AND d.trigger_event_id=$12`,
		string(scope.CascadeID), scope.Generation, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID),
		string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID), x.userID, x.groupID,
		string(x.sibling.Connection.Scope().ProviderConnectionID), clearRevision, scope.AggregateVersion, scope.TriggerEventID).
		Scan(&state.retained, &state.progress, &state.userLinked, &state.groupLinked, &state.userCleared, &state.groupCleared,
			&state.siblingLinked, &state.pending, &state.predecessorsDisposed, &state.currentClear); err != nil {
		t.Fatal("observe native current-link booleans and database-side retained-state digests without disclosing stored projections", err)
	}
	return state
}

func assertDirectoryDeletionExternalIDDeliveryEffects(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, results []scimpostgres.ConnectionDeletionExternalIDDispositionResult,
) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_external_id_progress),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-external-ids' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-external-ids' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_external_ids.progressed.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != len(results) || commands != len(results) || audits != len(results) || events != len(results) {
		t.Fatal("each native bounded external-ID page must retain exactly one checkpoint, command, successful audit and event", err)
	}
	for _, result := range results {
		var exact bool
		if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT p.command_id=$3 AND p.hold_revision=$4
 AND p.processed=$5 AND p.changed=$6 AND (p.next_phase=2)=$7 AND p.processed_at<=clock_timestamp()
 AND EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.dispose-external-ids')
 AND (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-external-ids' AND a.outcome=1)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_external_ids.progressed.v1')=1
 FROM scim.connection_delete_external_id_progress p WHERE p.cascade_id=$1 AND p.generation=$2 AND p.revision=$8`,
			string(scope.CascadeID), scope.Generation, string(result.CommandID), result.HoldRevision,
			result.Processed, result.Changed, result.Exhausted, result.Revision).Scan(&exact); err != nil || !exact {
			t.Fatal("native external-ID progression lost an original returned page, clear decision or same-command effect bindings", err)
		}
	}
}
