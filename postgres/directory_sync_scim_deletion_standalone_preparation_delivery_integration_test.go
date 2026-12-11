//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

func prepareDirectoryDeletionStandalonePatch(t *testing.T, x managedDirectoryDeletionFixture) {
	t.Helper()
	f := x.provider.f
	before, err := x.managed.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.UserGet, Credential: x.created.Bearer, ResourceID: x.userID})
	if err != nil || before.Status != 200 || before.ETag == "" {
		t.Fatal("read the genuine active target User and its strong original version before standalone PATCH", err)
	}
	var beforeUser, afterUser struct {
		ID, UserName, ExternalID string
		Active                   bool
	}
	if json.Unmarshal(before.Body, &beforeUser) != nil || beforeUser.ID != x.userID || !beforeUser.Active {
		t.Fatal("the standalone PATCH target lacks its original active local User identity")
	}
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		if ctx.Err() != nil || client.ID != directoryTestActor || client.TenantID != x.scope.TenantID {
			t.Error("standalone PATCH admission lost its current managed provisioning principal")
			return scim.NewError(403, "")
		}
		return nil
	}
	memberships := func() string {
		var digest string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(sha256(convert_to(jsonb_build_object(
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'team_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.team_memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g))::text,'UTF8')),'hex')`).Scan(&digest); err != nil {
			t.Fatal("observe original Group and local membership proofs without disclosing stored rows", err)
		}
		return digest
	}
	localBefore := memberships()
	request := scim.Request{Operation: scim.UserPatch, Credential: x.created.Bearer, ResourceID: x.userID,
		IfMatch: before.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"ManagedDirectoryPreparedMember"}]}`)}
	patched, err := x.managed.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, request, admit)
	if err != nil || patched.Status != 200 || patched.ETag == "" || patched.ETag == before.ETag ||
		json.Unmarshal(patched.Body, &afterUser) != nil || afterUser.UserName != "ManagedDirectoryPreparedMember" ||
		afterUser.ID != beforeUser.ID || afterUser.Active != beforeUser.Active || afterUser.ExternalID != beforeUser.ExternalID || memberships() != localBefore {
		t.Fatal("native standalone PATCH did not preserve the original identity, active/external-ID meaning and Group/local memberships", err)
	}
	var command, ciphertextDigest string
	var terminal bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT u.command_id,encode(sha256(m.request_preparation_ciphertext),'hex'),
 c.state='committed' AND c.terminal_class='committed' AND c.result IS NOT NULL AND c.purpose=$6
 AND octet_length(m.request_preparation_identity)=32 AND octet_length(m.request_preparation_ciphertext)>0
 AND (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=c.command_id)=1
 AND (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=c.command_id)=1
 FROM scim.users u JOIN identity.commands c ON c.command_id=decode(translate(u.command_id,'-_','+/')||'==','base64')
 JOIN identity.request_key_mappings m ON m.command_id=c.command_id AND m.route_id=$6 AND m.method='PATCH'
 WHERE u.tenant_id=$1 AND u.organization_id=$2 AND u.provider_id=$3 AND u.connection_id=$4 AND u.resource_id=$5 AND u.user_id=$5`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.userID,
		string(scim.UserPatch)).Scan(&command, &ciphertextDigest, &terminal); err != nil || !terminal || ciphertextDigest == "" {
		t.Fatal("the actual terminal standalone PATCH lacks authenticated retained preparation and native command/effect custody", err)
	}
	replayed, err := x.managed.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, request, admit)
	if err != nil || replayed.Status != patched.Status || replayed.ETag != patched.ETag || replayed.Location != patched.Location ||
		!bytes.Equal(replayed.Body, patched.Body) || memberships() != localBefore {
		t.Fatal("native original PATCH replay changed its terminal result or local membership meaning", err)
	}
	var exact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(sha256(request_preparation_ciphertext),'hex')=$2
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, command, ciphertextDigest).Scan(&exact); err != nil || !exact {
		t.Fatal("native PATCH replay replaced its original retained encrypted input", err)
	}
}

func exerciseDirectoryDeletionStandalonePreparationDelivery(t *testing.T, x managedDirectoryDeletionFixture,
	service *scimpostgres.ManagedConnectionService, deletion scimpostgres.ConnectionDeletionBulkScope, clearRevision uint64,
) {
	t.Helper()
	f := x.provider.f
	history, err := (kernel.SCIMStandalonePreparationDispositionMigrationSource{
		Base: f.history, Version: 719, ValidationVersion: 720,
	}).Load(f.ctx)
	if err != nil || len(history) < 2 {
		t.Fatal("load the two native standalone preparation disposition migrations", err)
	}
	for _, step := range history[len(history)-2:] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install native exact standalone preparation erasure and correlation guards", err)
		}
	}
	before := directoryDeletionStandalonePreparationDeliveryState(t, x)
	if !before.terminal || !before.preparationPresent || before.identityDigest == "" || before.ciphertextDigest == "" || before.markerDigest != "" {
		t.Fatal("standalone preparation disposition requires the exact retained original terminal User PATCH")
	}
	original, err := identity.ParseCommandID(before.original)
	if err != nil {
		t.Fatal(err)
	}
	request := scimpostgres.ConnectionDeletionStandalonePreparationRequest{
		Scope: deletion, HoldRevision: clearRevision, OriginalCommandID: original,
	}
	priorCustody := directoryDeletionBulkPreparationDeliveryState(t, x, deletion)
	denied, err := service.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, request,
		directoryGenerationKey(t, "directory-deletion-standalone-no-dedicated-authority"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (scimpostgres.ConnectionDeletionStandalonePreparationResult{}) ||
		directoryDeletionStandalonePreparationDeliveryState(t, x) != before || directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != priorCustody {
		t.Fatal("other retention authorities replaced exact independent standalone preparation permission", err)
	}
	var actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id FROM scim.connection_delete_cascades d
 JOIN audit.identity_command_bindings b ON b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
 JOIN audit.records r ON r.record_id=b.event_id AND r.tenant_id=d.tenant_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND r.action='identity.scim.delete_connection' AND r.outcome=1`,
		string(deletion.CascadeID), deletion.Generation).Scan(&actor); err != nil || actor == "" {
		t.Fatal("retain the genuine original administrator for exact standalone preparation authority", err)
	}
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
			d.Request.Action == scimpostgres.ConnectionDeletionStandalonePreparationDispositionPermission &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clearRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "standalone-patch-preparation")
	})
	owner, err := service.WithConnectionDeletionStandalonePreparationDisposition(policy)
	if err != nil {
		t.Fatal("select independently scoped standalone preparation retention authority", err)
	}
	key := directoryGenerationKey(t, "directory-deletion-standalone-original-disposition")
	disposed, err := owner.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == original || disposed.OriginalCommandID != original || disposed.HoldRevision != clearRevision {
		t.Fatal("the native owner did not dispose the exact authenticated original PATCH preparation", err)
	}
	after := directoryDeletionStandalonePreparationDeliveryState(t, x)
	if after.preparationPresent || after.ciphertextDigest != "" || after.markerDigest == "" || !after.terminal ||
		after.original != before.original || after.identityDigest != before.identityDigest || after.retained != before.retained ||
		directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != priorCustody {
		t.Fatal("standalone erasure changed its retained commitment, original terminal result, prior proofs, local identity or sibling state")
	}
	assertDirectoryDeletionStandalonePreparationEffects(t, x, disposed)
	stableNative := directoryDeletionVerifierDeliveryState(t, x, deletion)
	for range 2 {
		reconstructed, err := service.WithConnectionDeletionStandalonePreparationDisposition(policy)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, request, key)
		if err != nil || recovered != disposed || directoryDeletionStandalonePreparationDeliveryState(t, x) != after ||
			directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != priorCustody ||
			directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
			t.Fatal("exact native standalone disposition replay changed its original receipt, terminal custody or pending local state", err)
		}
		assertDirectoryDeletionStandalonePreparationEffects(t, x, disposed)
	}
	if response, err := service.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID,
		scim.Request{Operation: scim.UserList, Credential: x.sibling.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("disposing one retired standalone preparation denied the live sibling's original bearer", err)
	}
	if directoryDeletionStandalonePreparationDeliveryState(t, x) != after || directoryDeletionBulkPreparationDeliveryState(t, x, deletion) != priorCustody ||
		directoryDeletionVerifierDeliveryState(t, x, deletion) != stableNative {
		t.Fatal("observing the live sibling changed retained standalone preparation disposition")
	}
}

type directoryDeletionStandalonePreparationState struct {
	original, retained, identityDigest, ciphertextDigest, markerDigest string
	preparationPresent, terminal                                       bool
}

func directoryDeletionStandalonePreparationDeliveryState(t *testing.T, x managedDirectoryDeletionFixture) directoryDeletionStandalonePreparationState {
	t.Helper()
	var state directoryDeletionStandalonePreparationState
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH disposition_commands AS (
 SELECT command_id FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-standalone-preparation')
 SELECT u.command_id,encode(sha256(convert_to(jsonb_build_object(
 'mappings',(SELECT jsonb_agg(CASE WHEN k.command_id=c.command_id THEN to_jsonb(k)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by']
  ELSE to_jsonb(k) END ORDER BY k.command_id) FROM identity.request_key_mappings k
  WHERE k.route_id<>'identity.scim.connection-delete.dispose-standalone-preparation'),
 'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.request_key_aliases a),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j WHERE NOT EXISTS(SELECT 1 FROM disposition_commands o WHERE o.command_id=j.command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(i) ORDER BY command_id) FROM identity.identity_command_id_claims i WHERE NOT EXISTS(SELECT 1 FROM disposition_commands o WHERE o.command_id=i.command_id)),
 'audit_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE NOT EXISTS(SELECT 1 FROM disposition_commands o WHERE o.command_id=b.command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a WHERE NOT EXISTS(
  SELECT 1 FROM audit.identity_command_bindings b JOIN disposition_commands o ON o.command_id=b.command_id WHERE b.event_id=a.record_id)),
 'outbox_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b WHERE NOT EXISTS(SELECT 1 FROM disposition_commands o WHERE o.command_id=b.command_id)),
 'outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e WHERE NOT EXISTS(
  SELECT 1 FROM public.identity_outbox_bindings b JOIN disposition_commands o ON o.command_id=b.command_id WHERE b.effect_id=e.id)))::text,'UTF8')),'hex'),
 encode(sha256(m.request_preparation_identity),'hex'),COALESCE(encode(sha256(m.request_preparation_ciphertext),'hex'),''),
 COALESCE(encode(sha256(m.request_preparation_erased_by),'hex'),''),m.request_preparation_ciphertext IS NOT NULL,
 c.state='committed' AND c.terminal_class='committed' AND c.result IS NOT NULL AND c.purpose=$6
 AND octet_length(m.request_preparation_identity)=32
 FROM scim.users u JOIN identity.commands c ON c.command_id=decode(translate(u.command_id,'-_','+/')||'==','base64')
 JOIN identity.request_key_mappings m ON m.command_id=c.command_id AND m.route_id=$6 AND m.method='PATCH'
 WHERE u.tenant_id=$1 AND u.organization_id=$2 AND u.provider_id=$3 AND u.connection_id=$4 AND u.resource_id=$5 AND u.user_id=$5`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.userID,
		string(scim.UserPatch)).Scan(&state.original, &state.retained, &state.identityDigest, &state.ciphertextDigest,
		&state.markerDigest, &state.preparationPresent, &state.terminal); err != nil {
		t.Fatal("observe only database-side original PATCH custody digests and preparation presence", err)
	}
	return state
}

func assertDirectoryDeletionStandalonePreparationEffects(t *testing.T, x managedDirectoryDeletionFixture,
	want scimpostgres.ConnectionDeletionStandalonePreparationResult,
) {
	t.Helper()
	var exact bool
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT c.state='committed' AND c.terminal_class='committed'
 AND c.result IS NOT NULL AND c.purpose='identity.scim.connection-delete.dispose-standalone-preparation'
 AND (SELECT count(*) FROM identity.commands WHERE purpose=c.purpose AND state='committed')=1
 AND (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=c.command_id)=1
 AND (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=c.command_id AND a.action=c.purpose AND a.outcome=1)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=c.command_id AND e.topic='scim.connection_deletion_standalone_preparation.disposed.v1')=1
 AND EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.command_id=decode(translate($2,'-_','+/')||'==','base64')
  AND m.request_preparation_ciphertext IS NULL AND m.request_preparation_erased_by=c.command_id AND octet_length(m.request_preparation_identity)=32)
 FROM identity.commands c WHERE c.command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(want.CommandID), string(want.OriginalCommandID)).Scan(&exact); err != nil || !exact {
		t.Fatal("standalone disposition lost its exact operator marker, original committed receipt, claim, audit or event", err)
	}
}
