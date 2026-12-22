//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The target and the independently present ordinary/role contributions come
// from native owner Work. Only the 128 preceding unattributed legacy parents
// are synthetic. They force a real continuation without lending removal
// authority to an omitted edge. No source-pass frontier or pending input is
// seeded here: the consumer test must create those through Start and Advance.
type directorySourcePassRetainedGroupFixture struct {
	journey    directoryMixedJourney
	start      ssopg.DirectorySyncStartRequest
	scope      organizationpg.DirectoryTeamInventoryScope
	first      organizationpg.DirectoryTeamMemberInventoryPage
	second     organizationpg.DirectoryTeamMemberInventoryPage
	preserved  string
	checkpoint [32]byte
}

func newDirectorySourcePassRetainedGroupFixture(t *testing.T) directorySourcePassRetainedGroupFixture {
	t.Helper()
	return newDirectorySourcePassRetainedGroupFixtureWith(t, withdrawDiscoveredGroupMember)
}

// changeSource makes the target edge's source change that the selected pass
// must act on, after the genuine contributions exist.
func newDirectorySourcePassRetainedGroupFixtureWith(t *testing.T, changeSource func(*testing.T, directoryMixedJourney)) directorySourcePassRetainedGroupFixture {
	t.Helper()
	j := newPagedDiscoveredGroupWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	reader, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	scope := organizationpg.DirectoryTeamInventoryScope{
		TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
		ProviderID: organization.ID(j.generation.Provider), ConnectionID: organization.ID(j.scope.ConnectionID),
		SourceGeneration: j.generation.ProviderVersion, MappingVersion: j.generation.MappingVersion,
	}
	first, err := reader.ObserveDirectoryTeamMemberInventoryPage(f.ctx, scope, organizationpg.DirectoryTeamMemberInventoryCursor{}, 128)
	if err != nil || len(first.Entries) != 128 || !first.More || first.Next == (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("fixture must require the native retained-parent continuation", err)
	}
	for _, entry := range first.Entries {
		if entry.Source != (organizationpg.DirectoryTeamMemberSource{}) {
			t.Fatal("preceding legacy page unexpectedly acquired member attribution")
		}
	}
	second, err := reader.ObserveDirectoryTeamMemberInventoryPage(f.ctx, scope, first.Next, 128)
	if err != nil || second.More || second.Next != (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("fixture must exhaust its exact retained suffix on the second page", err)
	}

	// Give the positive pass the same explicit mappings as both genuine
	// ordinary producers; a new mapping must not fabricate ownership of either.
	members := []scimorganization.DirectoryMemberUserMapping{
		{MemberID: j.users[0], UserID: identity.UserID(j.users[0])},
		{MemberID: j.users[1], UserID: identity.UserID(j.users[1])},
		{MemberID: x.userID, UserID: identity.UserID(x.userID)},
	}
	var ordinary []scimorganization.DirectoryGroupTeamMapping
	targets := 0
	for _, entry := range second.Entries {
		if entry.Parent.RetainedGrantVersion != 0 || entry.Source == (organizationpg.DirectoryTeamMemberSource{}) {
			continue
		}
		ordinary = append(ordinary, scimorganization.DirectoryGroupTeamMapping{
			GroupID: string(entry.Parent.Scope.GroupID), TeamID: entry.Parent.Scope.TeamID,
		})
		if string(entry.Parent.Scope.GroupID) == j.groups[0] {
			targets++
		}
	}
	if len(ordinary) != 2 || targets != 1 {
		t.Fatal("second page must contain the genuine target and still-present ordinary contribution")
	}
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: j.generation.Provider,
		ConnectionID: j.scope.ConnectionID, MappingVersion: scope.MappingVersion, Members: members,
		AllowAdmission: true, AllowWithdrawal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: j.generation.Provider,
		ConnectionID: j.scope.ConnectionID, MappingVersion: scope.MappingVersion, Members: members, Groups: ordinary,
	})
	if err != nil {
		t.Fatal(err)
	}
	j.config.Mapping, err = scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{
		Users: users, Groups: groups, Roles: j.roleMapping,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The inherited Group references an unrelated fixture User. Retire that
	// Group through native CRUD, as in the existing positive SourcePass journey.
	baseline, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: x.groupID})
	if err != nil || baseline.Status != 200 {
		t.Fatal("read inherited unrelated Group", err)
	}
	deleted, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete, Credential: x.bearer,
		ResourceID: x.groupID, IfMatch: baseline.ETag})
	if err != nil || deleted.Status != 204 {
		t.Fatal("retire inherited unrelated Group before the selected pass", err)
	}
	changeSource(t, j)
	closed, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{
		GenerationID: j.generation.ID, ExpectedVersion: j.generation.Version,
		Key: directoryGenerationKey(t, "source-pass-retained-group-predecessor"),
	})
	if err != nil || closed.Generation.State != ssopg.DirectorySyncCanceled || closed.Generation.Checkpoint != j.generation.Checkpoint {
		t.Fatal("close only the historical generation while retaining its genuine contributions", err)
	}
	j.generation = closed.Generation
	return directorySourcePassRetainedGroupFixture{
		journey: j, start: directorySelectedStartRequest(t, x, "source-pass-retained-group-selected"),
		scope: scope, first: first, second: second,
		preserved: discoveredGroupWithdrawalPreservedState(t, j), checkpoint: closed.Generation.Checkpoint,
	}
}

// Read the actual absent direct edge and exact active mapped User separately
// from inventory. Neither the second page nor its continuation proves absence.
func (x directorySourcePassRetainedGroupFixture) requireAbsentActiveSource(t *testing.T, original scimpostgres.DirectorySourceObservation) {
	t.Helper()
	j, f := x.journey, x.journey.fixture.provider.f
	edges, err := j.config.Source.ReadDirectoryGroupEdgeStates(f.ctx, original, []scimpostgres.DirectoryGroupRoleEdge{{
		GroupID: j.groups[0], MemberResourceID: j.users[1], UserID: identity.UserID(j.users[1]),
	}})
	if err != nil || len(edges) != 1 || edges[0] != scimpostgres.DirectoryGroupEdgeAbsent {
		t.Fatal("the actual direct Group edge must be absent", err)
	}
	users, err := j.config.Source.ReadDirectoryUserStates(f.ctx, original, []scimpostgres.DirectoryUserTarget{{
		ResourceID: j.users[1], UserID: identity.UserID(j.users[1]),
	}})
	if err != nil || len(users) != 1 || users[0].State != scimpostgres.DirectoryMembershipUserActive {
		t.Fatal("the exact mapped User must remain explicitly active", err)
	}
}
