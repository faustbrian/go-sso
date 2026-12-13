//go:build integration

package postgres_test

import (
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The shared fixture appends its existing generation migration 699 last.
// This new optional table follows the team/role histories through 691.
const directoryMemberSourceFixtureMigrationVersion = 698

func directoryMemberSourceSnapshot(t *testing.T, f *orgFixture) string {
	t.Helper()
	var got string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id),'[]'::jsonb)::text
 FROM organization.directory_team_member_sources m`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNativeDirectoryMemberSourceSelectedRetainsExactStoredUserAndEpochs(t *testing.T) {
	for _, mappingVersion := range []uint64{1, 5} {
		t.Run("mapping-"+strconv.FormatUint(mappingVersion, 10), func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryTeamMemberMigrationSource{Version: directoryMemberSourceFixtureMigrationVersion})
			f := x.provider.f
			providerVersion := x.providerVersion
			if mappingVersion != 1 {
				// These are real authoritative stored epochs, not values invented by
				// a mapper. The generation and original Work must admit them exactly.
				providerVersion += 2
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET metadata_version=$4::numeric,metadata_mapping_version=$5::numeric
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID,
					strconv.FormatUint(providerVersion, 10), strconv.FormatUint(mappingVersion, 10)); err != nil {
					t.Fatal(err)
				}
			}
			// A SCIM resource and its existing stored local User deliberately differ.
			// The unchanged SCIM Work edge fence, not the mapper alone, admits this.
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id='owner' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
				string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, x.userID); err != nil {
				t.Fatal(err)
			}
			mapper, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
				TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: mappingVersion,
				Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}},
				Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: "owner"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			config := x.workerConfig(t)
			config.Mapping = mapper
			ordinary, err := x.sync.WithGroupEdges(config)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := ordinary.WithMemberSourceProvenance()
			if err != nil {
				t.Fatal(err)
			}
			started, err := x.sync.Start(f.ctx, ssopg.DirectorySyncStartRequest{ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: providerVersion,
				MappingVersion: mappingVersion, Mode: ssopg.DirectorySyncApply, Key: directoryGenerationKey(t, "member-source-exact")})
			if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("start exact live source incarnation", err)
			}
			batch := x.batch(t, started.Generation, sso.DirectoryMembershipAdd)
			result, err := selected.Apply(f.ctx, started.Generation.ID, batch)
			if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.ChildOutcomes[0].Binding.UserID != "owner" {
				t.Fatal("selected actual Group child did not commit against stored local User", err)
			}
			var resource, local, grant, member, provider, mapping, connection string
			var active bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.member_resource_id::text,m.user_id::text,m.grant_version::text,m.organization_member_version::text,
 m.provider_version::text,m.mapping_version::text,m.connection_version::text,g.active
 FROM organization.directory_team_member_sources m JOIN organization.directory_team_grants g
 USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE m.grant_version=g.version AND m.organization_member_version=g.organization_member_version`).Scan(&resource, &local, &grant, &member, &provider, &mapping, &connection, &active); err != nil ||
				resource != x.userID || local != "owner" || grant != "1" || member != "1" || provider != strconv.FormatUint(providerVersion, 10) || mapping != strconv.FormatUint(mappingVersion, 10) || connection != "1" || !active {
				t.Fatal("original Work lost exact resource/local User or source/parent versions", err)
			}
			before := directoryMemberSourceSnapshot(t, f)
			for _, retry := range []*ssopg.DirectoryGroupSyncService{selected, ordinary} {
				replayed, err := retry.Apply(f.ctx, started.Generation.ID, batch)
				if err != nil || !reflect.DeepEqual(replayed, result) || directoryMemberSourceSnapshot(t, f) != before {
					t.Fatal("replay changed the original receipt or member evidence", err)
				}
			}
			status, err := x.sync.Status(f.ctx, started.Generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			premature := x.batch(t, status, sso.DirectoryMembershipRemove)
			if _, err := selected.Apply(f.ctx, status.ID, premature); err == nil || directoryMemberSourceSnapshot(t, f) != before {
				t.Fatal("unauthenticated absence changed the retained writer")
			}
			x.withdrawSourceMember(t)
			withdrawal := x.batch(t, status, sso.DirectoryMembershipRemove)
			withdrawn, err := selected.Apply(f.ctx, status.ID, withdrawal)
			if err != nil || len(withdrawn.ChildOutcomes) != 1 || withdrawn.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("authenticated exact absent edge did not retain its writer", err)
			}
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.member_resource_id::text,m.user_id::text,m.grant_version::text,g.active
 FROM organization.directory_team_member_sources m JOIN organization.directory_team_grants g
 USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE m.grant_version=g.version AND m.organization_member_version=g.organization_member_version`).Scan(&resource, &local, &grant, &active); err != nil || resource != x.userID || local != "owner" || grant != "2" || active {
				t.Fatal("withdrawal lost exact provenance or borrowed an older parent", err)
			}
			before = directoryMemberSourceSnapshot(t, f)
			// A later current source epoch never rewrites historical attribution.
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET metadata_version=metadata_version+1,metadata_mapping_version=metadata_mapping_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
				t.Fatal(err)
			}
			if directoryMemberSourceSnapshot(t, f) != before {
				t.Fatal("current provider mapping was backfilled into historical evidence")
			}
		})
	}
}

func TestNativeDirectoryMemberSourceReplayDoesNotRelabelLegacy(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t, organizationpg.DirectoryTeamMemberMigrationSource{Version: directoryMemberSourceFixtureMigrationVersion})
	f := x.provider.f
	generation := x.start(t)
	batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	ordinary := x.worker(t, x.sync)
	result, err := ordinary.Apply(f.ctx, generation.ID, batch)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit genuine legacy Group command", err)
	}
	if directoryMemberSourceSnapshot(t, f) != "[]" {
		t.Fatal("default writer created optional evidence")
	}
	selected, err := ordinary.WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := selected.Apply(f.ctx, generation.ID, batch)
	if err != nil || !reflect.DeepEqual(replay, result) || directoryMemberSourceSnapshot(t, f) != "[]" {
		t.Fatal("selection relabeled a settled legacy command", err)
	}
}

func TestNativeDirectoryMemberSourceMixedRetainsOnlyExactGroupWriters(t *testing.T) {
	journey := newDirectoryMixedJourney(t, organizationpg.DirectoryTeamMemberMigrationSource{Version: directoryMemberSourceFixtureMigrationVersion})
	f := journey.fixture.provider.f
	ordinary := journey.worker(t, f.pool)
	selected, err := ordinary.WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	result, err := selected.ApplyGeneration(f.ctx, journey.request)
	if err != nil {
		t.Fatal("selected mixed original Work", err)
	}
	journey.assertSettled(t, result)
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT group_id::text,user_id::text,member_resource_id::text,provider_version::text,mapping_version::text,connection_version::text
 FROM organization.directory_team_member_sources ORDER BY group_id,user_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := make(map[string]string)
	for rows.Next() {
		var group, local, resource, provider, mapping, connection string
		if err := rows.Scan(&group, &local, &resource, &provider, &mapping, &connection); err != nil {
			t.Fatal(err)
		}
		if local != resource || provider != strconv.FormatUint(journey.generation.ProviderVersion, 10) || mapping != "1" || connection != "1" {
			t.Fatal("mixed writer changed the exact admitted member or source epochs")
		}
		got[group] = resource
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if !reflect.DeepEqual(got, map[string]string{journey.groups[0]: journey.users[1], journey.groups[1]: journey.users[0]}) {
		t.Fatal("User children were attributed or a selected mixed Group/role writer was omitted")
	}
	before := directoryMemberSourceSnapshot(t, f)
	for _, retry := range []*ssopg.DirectoryMixedSyncService{selected, ordinary} {
		replay, err := retry.ApplyGeneration(f.ctx, journey.request)
		if err != nil || !reflect.DeepEqual(replay, result) || directoryMemberSourceSnapshot(t, f) != before {
			t.Fatal("mixed original recovery rewrote member provenance", err)
		}
	}
}

func TestNativeDirectoryMemberSourceMissingMigrationRollsBackOriginalWork(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	generation := x.start(t)
	batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	selected, err := x.worker(t, x.sync).WithMemberSourceProvenance()
	if err != nil {
		t.Fatal(err)
	}
	result, err := selected.Apply(f.ctx, generation.ID, batch)
	if err == nil || len(result.ChildOutcomes) == 1 && result.ChildOutcomes[0].Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("selected write succeeded without its migration")
	}
	var grants, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.directory_team_grants),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1')`).Scan(&grants, &events); err != nil || grants != 0 || events != 0 {
		t.Fatal("missing schema left provisional Group effects", err)
	}
}
