//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

func prepareDirectoryDeletionTerminalBulkMutation(t *testing.T, x managedDirectoryDeletionFixture) identity.CommandID {
	t.Helper()
	f := x.provider.f
	groups := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	for _, source := range []migrations.Source{
		kernel.CanonicalSCIMBulkRequestMigrationSource{Base: kernel.CanonicalSAMLStartRequestMigrationSource{
			Base: kernel.CanonicalRequestMigrationSource{Base: f.history, Version: 680}, Version: 713}, Version: 715},
		scimpostgres.BulkGroupMutationMigrationSource{Base: scimpostgres.BulkChildExecutionMigrationSource{
			Base: scimpostgres.BulkAdmissionMigrationSource{Base: groups, Version: 702}, Version: 703}, Version: 717},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load native canonical Bulk and Group mutation preparation migrations", err)
		}
		for _, step := range steps {
			if step.Version() < 713 {
				continue
			}
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install native canonical Bulk and Group mutation preparation storage before deletion", err)
			}
		}
	}
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		if ctx.Err() != nil || client.ID != directoryTestActor || client.TenantID != x.scope.TenantID {
			t.Error("managed Bulk did not admit the original current native provisioning client")
			return scim.NewError(403, "")
		}
		return nil
	}
	read := scim.Request{Operation: scim.GroupGet, Credential: x.created.Bearer, ResourceID: x.groupID}
	before, err := x.managed.ExecuteManagedAdmittedGroupRead(f.ctx, x.scope.TenantID, read, scim.DefaultGroupMembers, admit)
	if err != nil || before.Status != 200 || before.ETag == "" {
		t.Fatal("read the actual live managed Group and its strong original version before Bulk admission", err)
	}
	var beforeGroup, afterGroup struct {
		ExternalID string
		Members    []struct{ Value, Type string }
	}
	if json.Unmarshal(before.Body, &beforeGroup) != nil || len(beforeGroup.Members) != 1 || beforeGroup.Members[0].Value != x.userID {
		t.Fatal("the native Group mutation target lacks its original local User membership")
	}
	membershipDigest := func() string {
		var digest string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(sha256(convert_to(jsonb_build_object(
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'team_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.team_memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g))::text,'UTF8')),'hex')`).Scan(&digest); err != nil {
			t.Fatal("observe original local Team and organization membership without disclosing stored rows", err)
		}
		return digest
	}
	localBefore := membershipDigest()
	body, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{{"method": "PATCH", "path": "/Groups/" + x.groupID, "version": before.ETag,
			"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Managed directory Bulk preparation"}]}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	key := directoryGenerationKey(t, "directory-deletion-original-terminal-bulk")
	request := scim.BulkRequest{Credential: x.created.Bearer, Body: body, IdempotencyKey: &key}
	policy := scimpostgres.ManagedGroupBulkPolicy{MaximumMembers: scim.DefaultGroupMembers,
		Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	wire, err := x.managed.ExecuteManagedGroupBulkProtocol(f.ctx, x.scope.TenantID, request, policy, admit)
	if err != nil || len(wire) == 0 {
		t.Fatal("commit a genuine conditional Group PATCH through public current managed Bulk admission", err)
	}
	var response struct {
		Operations []struct {
			Method, Status, Location string
			Version                  scim.Version
		}
	}
	if json.Unmarshal(wire, &response) != nil || len(response.Operations) != 1 || response.Operations[0].Method != "PATCH" ||
		response.Operations[0].Status != "200" || response.Operations[0].Version == "" || response.Operations[0].Version == before.ETag ||
		response.Operations[0].Location != "https://directory.example.test/scim/v2/Groups/"+x.groupID {
		t.Fatal("public managed Bulk did not return the original successful conditional Group mutation")
	}
	after, err := x.managed.ExecuteManagedAdmittedGroupRead(f.ctx, x.scope.TenantID, read, scim.DefaultGroupMembers, admit)
	if err != nil || after.Status != 200 || after.ETag != response.Operations[0].Version ||
		!bytes.Contains(after.Body, []byte(`"Managed directory Bulk preparation"`)) || json.Unmarshal(after.Body, &afterGroup) != nil ||
		!reflect.DeepEqual(afterGroup.Members, beforeGroup.Members) || afterGroup.ExternalID != beforeGroup.ExternalID || membershipDigest() != localBefore {
		t.Fatal("native Bulk PATCH did not preserve the original Group, Team and local membership proofs", err)
	}
	var parent string
	var preparationDigest string
	var terminal, retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.parent_id,
 p.child_count=1 AND b.ordinal=0 AND b.status='succeeded' AND b.result_code=200
 AND b.result_resource_id=$5 AND b.result_version=$6
 AND EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') AND c.state='committed'),
 b.group_mutation_input IS NOT NULL AND octet_length(b.group_mutation_input)>0,encode(sha256(b.group_mutation_input),'hex')
 FROM scim.bulk_requests p JOIN scim.bulk_children b USING(parent_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.connection_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID,
		x.groupID, string(response.Operations[0].Version)).Scan(&parent, &terminal, &retained, &preparationDigest); err != nil || !terminal || !retained || preparationDigest == "" {
		t.Fatal("the public managed mutation lacks a genuine terminal native child and retained encrypted preparation", err)
	}
	parentID, err := identity.ParseCommandID(parent)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := x.managed.ExecuteManagedGroupBulkProtocol(f.ctx, x.scope.TenantID, request, policy, admit)
	if err != nil || !bytes.Equal(replayed, wire) || membershipDigest() != localBefore {
		t.Fatal("the live native Bulk owner did not replay its original terminal result and stable membership", err)
	}
	var exactPreparation bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT group_mutation_input IS NOT NULL AND encode(sha256(group_mutation_input),'hex')=$2
 FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=0 AND status='succeeded'`, parent, preparationDigest).Scan(&exactPreparation); err != nil || !exactPreparation {
		t.Fatal("native terminal replay replaced or removed the original retained preparation", err)
	}
	return parentID
}

func exerciseDirectoryDeletionBulkPreparationDelivery(t *testing.T, x managedDirectoryDeletionFixture,
	service *scimpostgres.ManagedConnectionService, deletion scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) {
	t.Helper()
	f := x.provider.f
	steps, err := (scimpostgres.ConnectionDeletionBulkPreparationDispositionMigrationSource{Version: 718}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load native terminal Bulk preparation disposition progress", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install native terminal Bulk preparation disposition progress", err)
	}
	before := directoryDeletionBulkPreparationDeliveryState(t, x, deletion)
	if !before.preparationPresent || !before.terminal || !before.pending || before.parent == "" {
		t.Fatal("native preparation disposition requires an actual retained preparation and original terminal child under the pending target")
	}
	request := scimpostgres.ConnectionDeletionBulkPreparationDispositionRequest{Scope: deletion, HoldRevision: clearRevision}
	denied, err := service.DisposeConnectionDeletionBulkPreparations(f.ctx, x.admin, request,
		directoryGenerationKey(t, "directory-deletion-preparation-no-dedicated-authority"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (scimpostgres.ConnectionDeletionBulkPreparationDispositionResult{}) ||
		directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != before {
		t.Fatal("other retention permissions replaced exact independent terminal-preparation authority", err)
	}
	var actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id FROM scim.connection_delete_cascades d
 JOIN audit.identity_command_bindings b ON b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
 JOIN audit.records r ON r.record_id=b.event_id AND r.tenant_id=d.tenant_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND r.action='identity.scim.delete_connection' AND r.outcome=1`,
		string(deletion.CascadeID), deletion.Generation).Scan(&actor); err != nil || actor == "" {
		t.Fatal("retain the genuine original administrator for independent preparation authority", err)
	}
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionBulkPreparationDispositionPermission &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clearRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "bulk-mutation-preparations")
	})
	owner, err := service.WithConnectionDeletionBulkPreparationDisposition(policy)
	if err != nil {
		t.Fatal("select independent exact terminal-preparation retention authority", err)
	}
	key := directoryGenerationKey(t, "directory-deletion-preparation-original-page")
	disposed, err := owner.DisposeConnectionDeletionBulkPreparations(f.ctx, x.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == identity.CommandID(before.parent) || disposed.Revision != 1 ||
		disposed.HoldRevision != clearRevision || disposed.ParentID != identity.CommandID(before.parent) || disposed.Disposed != 1 || !disposed.Exhausted {
		t.Fatal("native disposition did not remove one actual preparation from its original terminal parent in one exhausted page", err)
	}
	after := directoryDeletionBulkPreparationDeliveryState(t, x, deletion)
	if after.preparationPresent || !after.terminal || !after.pending || after.parent != before.parent || after.retained != before.retained {
		t.Fatal("preparation removal changed retained terminal result custody, prior proofs, local membership, provider or sibling state")
	}
	assertDirectoryDeletionBulkPreparationDeliveryEffects(t, x, deletion, disposed)
	stableNative := directoryDeletionVerifierDeliveryState(t, x, deletion)
	for range 2 {
		reconstructed, err := service.WithConnectionDeletionBulkPreparationDisposition(policy)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := reconstructed.DisposeConnectionDeletionBulkPreparations(f.ctx, x.admin, request, key)
		if err != nil || recovered != disposed || directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != after ||
			directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
			t.Fatal("same-key native preparation recovery replaced its original page or repeated terminal effects", err)
		}
		assertDirectoryDeletionBulkPreparationDeliveryEffects(t, x, deletion, disposed)
	}
	exerciseDirectoryDeletionStandalonePreparationDelivery(t, x, owner, deletion, clearRevision)
}

type directoryDeletionBulkPreparationState struct {
	parent, retained, progress            string
	preparationPresent, terminal, pending bool
}

func directoryDeletionBulkPreparationDeliveryState(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope,
) directoryDeletionBulkPreparationState {
	t.Helper()
	var state directoryDeletionBulkPreparationState
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH originals AS (
 SELECT decode(translate(parent_id,'-_','+/')||'==','base64') AS command_id FROM scim.bulk_requests
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.bulk_children
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.connection_delete_cascades)
 SELECT p.parent_id,encode(sha256(convert_to(jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(CASE WHEN b.parent_id=p.parent_id THEN to_jsonb(b)-'group_mutation_input' ELSE to_jsonb(b) END ORDER BY parent_id,ordinal) FROM scim.bulk_children b),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c JOIN originals o USING(command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c JOIN originals o USING(command_id)),
 'keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.command_id) FROM identity.request_key_mappings k JOIN originals o USING(command_id)),
 'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.request_key_aliases a),
 'audits',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY a.command_id,r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id JOIN originals o ON o.command_id=a.command_id),
 'outbox',(SELECT jsonb_agg(to_jsonb(b)||jsonb_build_object('message',to_jsonb(e)) ORDER BY b.command_id,b.effect_id)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id JOIN originals o ON o.command_id=b.command_id),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'holds',(SELECT jsonb_agg(to_jsonb(h) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_hold_decisions h),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'team_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.team_memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g),
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text) FROM sso_providers.providers p),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM sso_providers.credentials c),
 'retirements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM sso_providers.directory_sync_source_retirements r),
 'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM sso_providers.directory_sync_generations g),
 'bulk',(SELECT jsonb_agg(to_jsonb(b) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_bulk_progress b),
 'sso_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_sso_acknowledgements a),
 'organization_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a),
 'audit_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a),
 'verifier_disposition',(SELECT jsonb_agg(to_jsonb(v) ORDER BY cascade_id,generation) FROM scim.connection_delete_verifier_dispositions v),
 'mapping_disposition',(SELECT jsonb_agg(to_jsonb(m) ORDER BY cascade_id,generation) FROM scim.connection_delete_mapping_dispositions m),
 'external_ids',(SELECT jsonb_agg(to_jsonb(e) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_external_id_progress e))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(COALESCE((SELECT jsonb_agg(to_jsonb(b) ORDER BY cascade_id,generation,revision)
  FROM scim.connection_delete_bulk_preparation_progress b),'[]'::jsonb)::text,'UTF8')),'hex'),
 b.group_mutation_input IS NOT NULL AND octet_length(b.group_mutation_input)>0,
 p.child_count=1 AND b.ordinal=0 AND b.status='succeeded' AND b.result_code=200 AND b.result_resource_id=$7,
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending'
 FROM scim.bulk_requests p JOIN scim.bulk_children b USING(parent_id)
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2 AND p.tenant_id=$3 AND p.organization_id=$4 AND p.provider_id=$5 AND p.connection_id=$6`,
		string(scope.CascadeID), scope.Generation, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID),
		string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID), x.groupID).
		Scan(&state.parent, &state.retained, &state.progress, &state.preparationPresent, &state.terminal, &state.pending); err != nil {
		t.Fatal("observe only native terminal preparation presence and database-side retained custody digests", err)
	}
	return state
}

func assertDirectoryDeletionBulkPreparationDeliveryEffects(t *testing.T, x managedDirectoryDeletionFixture,
	scope scimpostgres.ConnectionDeletionBulkScope, want scimpostgres.ConnectionDeletionBulkPreparationDispositionResult,
) {
	t.Helper()
	var exact bool
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT p.command_id=$3 AND p.hold_revision=$4 AND p.parent_id=$5
 AND p.revision=$6 AND p.disposed=$7 AND p.exhausted=$8 AND p.processed_at<=clock_timestamp()
 AND (SELECT count(*) FROM scim.connection_delete_bulk_preparation_progress)=1
 AND (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-bulk-preparations' AND state='committed')=1
 AND EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64')
  AND c.state='committed' AND c.purpose='identity.scim.connection-delete.dispose-bulk-preparations')
 AND (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-bulk-preparations' AND outcome=1)=1
 AND (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-bulk-preparations' AND a.outcome=1)=1
 AND (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_bulk_preparations.progressed.v1')=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_bulk_preparations.progressed.v1')=1
 FROM scim.connection_delete_bulk_preparation_progress p WHERE p.cascade_id=$1 AND p.generation=$2`,
		string(scope.CascadeID), scope.Generation, string(want.CommandID), want.HoldRevision, string(want.ParentID),
		want.Revision, want.Disposed, want.Exhausted).Scan(&exact); err != nil || !exact {
		t.Fatal("one actual preparation page lost its native original command, parent, clear revision or successful effects", err)
	}
}
