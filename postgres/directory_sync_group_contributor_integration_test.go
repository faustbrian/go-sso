//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectoryGroupGenerationContributorPreservesOriginalWork(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	generation := x.start(t)
	worker := x.worker(t, x.sync)
	for _, invalid := range []identity.CommandID{"", "invalid"} {
		if out, err := worker.ForGeneration(invalid); !errors.Is(err, sso.ErrInvalidInput) || out != nil {
			t.Fatal("malformed generation produced a usable contributor", err)
		}
	}
	contributor, err := worker.ForGeneration(generation.ID)
	if err != nil {
		t.Fatal("bind actual admitted generation to the public contributor port", err)
	}
	// An independent native Group contributes to the same team/User. Neither
	// that source nor the fixture's independent local membership is ours to retire.
	control, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer,
		IdempotencyKey: "contributor-control-group", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Independent source","members":[{"type":"User","value":"` + x.userID + `"}]}`)})
	if err != nil {
		t.Fatal("create actual independent source Group", err)
	}
	controlID := directoryFixtureSCIMID(t, control, 201)
	config := x.workerConfig(t)
	config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: generation.Provider,
		ConnectionID: x.scope.ConnectionID, MappingVersion: generation.MappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: controlID, TeamID: directoryTestTeam}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := x.sync.WithGroupEdges(config)
	if err != nil {
		t.Fatal(err)
	}
	controlDelta, err := sso.NewDirectoryGroupMembershipDelta(commandID(t), controlID, x.userID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	controlBatch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	controlBatch.Deltas = []sso.DirectoryDelta{controlDelta}
	if result, err := other.Apply(f.ctx, generation.ID, controlBatch); err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish independent attributed team grant through its actual owner", err)
	}
	generation = directoryContributorStatus(t, x, generation.ID)
	protected := directoryContributorProtectedState(t, x)
	add := x.batch(t, generation, sso.DirectoryMembershipAdd)
	foreign := add
	foreign.ConnectionID = "other-connection"
	if result, err := contributor.ApplyDirectoryDelta(f.ctx, foreign); !errors.Is(err, sso.ErrForbidden) || result.Checkpoint != ([32]byte{}) || len(result.ChildOutcomes) != 0 {
		t.Fatal("generation adapter bypassed original configured source scope", err)
	}
	result, err := contributor.ApplyDirectoryDelta(f.ctx, add)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("contributor port did not dispatch the existing registered child", err)
	}
	next, err := result.NextCheckpoint(add)
	if err != nil || next == generation.Checkpoint {
		t.Fatal("actual original child did not produce its source checkpoint", err)
	}
	generation = directoryContributorStatus(t, x, generation.ID)
	if generation.Checkpoint != next || generation.AppliedCount != 2 || directoryContributorProtectedState(t, x) != protected {
		t.Fatal("contributor lost its native checkpoint or overwrote unrelated authority")
	}
	// The native child Work must reject a removal while the actual source
	// still contains the edge, with no grant, event or checkpoint change.
	beforeRejected := directoryContributorEffects(t, x)
	remove := x.batch(t, generation, sso.DirectoryMembershipRemove)
	if rejected, err := contributor.ApplyDirectoryDelta(f.ctx, remove); err == nil || rejected.Checkpoint != ([32]byte{}) || directoryContributorEffects(t, x) != beforeRejected {
		t.Fatal("unproven source absence escaped the original Work rollback", err)
	}
	if current := directoryContributorStatus(t, x, generation.ID); current != generation {
		t.Fatal("rejected child advanced the original generation")
	}
	x.withdrawSourceMember(t)
	remove = x.batch(t, generation, sso.DirectoryMembershipRemove)
	original, err := remove.Deltas[0].GroupMembership()
	if err != nil {
		t.Fatal(err)
	}
	lossy, fault := providerLossService(t, f, x.provider.config, "SET state='reconciling',pending_batch")
	lossy, err = lossy.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lossySync, err := lossy.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := x.worker(t, lossySync).ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := uncertain.ApplyDirectoryDelta(f.ctx, remove)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || unknown.Checkpoint != ([32]byte{}) {
		t.Fatal("lost registered child COMMIT reply disclosed success or replaced custody", err)
	}
	if held := directoryContributorStatus(t, x, generation.ID); held.State != ssopg.DirectorySyncReconciling || held.Checkpoint != generation.Checkpoint || held.AppliedCount != 2 {
		t.Fatal("unknown child advanced the original source checkpoint")
	}
	committed := directoryContributorEffects(t, x)
	recovered, err := contributor.ApplyDirectoryDelta(f.ctx, remove)
	if err != nil || len(recovered.ChildOutcomes) != 1 || recovered.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || recovered.ChildOutcomes[0].Binding.CommandID != original.CommandID {
		t.Fatal("public contributor did not recover its exact original child", err)
	}
	expected, err := recovered.NextCheckpoint(remove)
	if err != nil || expected == generation.Checkpoint || directoryContributorEffects(t, x) != committed || directoryContributorProtectedState(t, x) != protected {
		t.Fatal("unknown recovery duplicated effects or changed local/other-source grants", err)
	}
	if current := directoryContributorStatus(t, x, generation.ID); current.Checkpoint != expected || current.AppliedCount != 3 || current.State != ssopg.DirectorySyncRunning {
		t.Fatal("exact recovery did not settle the original source checkpoint")
	}
	replayed, err := contributor.ApplyDirectoryDelta(f.ctx, remove)
	if err != nil || replayed.Checkpoint != recovered.Checkpoint || len(replayed.ChildOutcomes) != 1 || replayed.ChildOutcomes[0].Binding != recovered.ChildOutcomes[0].Binding || replayed.ChildOutcomes[0].AuditEventID != recovered.ChildOutcomes[0].AuditEventID || directoryContributorEffects(t, x) != committed {
		t.Fatal("same generation/batch/child retry changed original receipt or effects", err)
	}
	var active bool
	var version, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version,
 (SELECT count(*) FROM identity.commands WHERE purpose=$2 AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action=$2 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1')
 FROM organization.directory_team_grants WHERE group_id=$1`, x.groupID, sso.DirectoryTeamMembershipOperation().OperationID).Scan(&active, &version, &commands, &audits, &events); err != nil || active || version != 2 || commands != 3 || audits != 3 || events != 3 {
		t.Fatal("selected withdrawal lacks exact registered native effects", active, version, commands, audits, events, err)
	}
}

func directoryContributorStatus(t *testing.T, x directoryGroupApplyFixture, id identity.CommandID) ssopg.DirectorySyncGeneration {
	t.Helper()
	status, err := x.sync.Status(x.provider.f.ctx, id)
	if err != nil {
		t.Fatal("observe original generation", err)
	}
	return status
}

func directoryContributorProtectedState(t *testing.T, x directoryGroupApplyFixture) string {
	t.Helper()
	f := x.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'other_sources',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,user_id) FROM organization.directory_team_grants g WHERE group_id<>$1),
 'local',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id,user_id) FROM organization.team_memberships m),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY organization_id,user_id) FROM organization.memberships m),
 'teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY team_id) FROM organization.teams m),
 'users',(SELECT jsonb_agg(jsonb_build_array(user_id,status,version) ORDER BY user_id) FROM identity.users))::text`, x.groupID).Scan(&state); err != nil {
		t.Fatal("observe independent authoritative state", err)
	}
	return state
}

func directoryContributorEffects(t *testing.T, x directoryGroupApplyFixture) string {
	t.Helper()
	f := x.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,user_id) FROM organization.directory_team_grants g),
 'committed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE purpose=$1 AND state='committed'),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a WHERE action=$1 AND outcome=1),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM outbox_messages e WHERE topic='sso.directory_sync.team_membership_changed.v1'))::text`, sso.DirectoryTeamMembershipOperation().OperationID).Scan(&state); err != nil {
		t.Fatal("observe registered native child effects", err)
	}
	return state
}
