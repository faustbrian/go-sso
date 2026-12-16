//go:build integration

package postgres_test

import (
	"bytes"
	"reflect"
	"strconv"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// This proves the stored-terminal/native-caller bridge, not an installed root
// source-pass operation or arbitrary page-effect reconciliation. The original
// fixture's real mixed command settles before any traversal frontier is stored.
func TestNativeDirectorySourcePassStoredTerminalRepeatsFirstGroupsPage(t *testing.T) {
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	x, f := j.fixture, j.fixture.provider.f
	worker := retainedPendingMixedWorker(t, j, j.scope, j.config)
	applied, err := worker.ApplyGeneration(f.ctx, j.request)
	if err != nil || len(applied.ChildOutcomes) != len(j.request.Deltas) || applied.Checkpoint == ([32]byte{}) {
		t.Fatal("settle the genuine original effects before retaining traversal progress", err)
	}
	generation, err := x.sync.Status(f.ctx, j.generation.ID)
	if err != nil || generation.State != ssopg.DirectorySyncRunning {
		t.Fatal("read settled predecessor", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassFrontierSQLForTest); err != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	scope := scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID, ProviderID: string(generation.Provider), ConnectionID: j.scope.ConnectionID}
	original, err := j.config.Source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
	if err != nil || page.Epoch.Revision == 0 {
		t.Fatal("read original native User page", err)
	}
	frontier := ssopg.DirectorySourcePassTraversalStateForTest{ConnectionVersion: bindings.ConnectionVersion, Epoch: page.Epoch.Revision,
		ValidUntil: bindings.ValidUntil, Phase: "users"}
	persist := func(before *ssopg.DirectorySourcePassTraversalStateForTest, next ssopg.DirectorySourcePassTraversalStateForTest) {
		t.Helper()
		var phase any
		var cursor, terminal []byte
		if before != nil {
			phase, cursor, terminal = before.Phase, before.Cursor, before.Terminal
		}
		args := append(ssopg.DirectorySourcePassPlanKeyForTest(scope, generation), strconv.FormatUint(next.ConnectionVersion, 10),
			strconv.FormatUint(next.Epoch, 10), next.ValidUntil, next.Phase, next.Cursor, phase, cursor, next.Terminal, terminal)
		tag, err := f.pool.Raw().Exec(f.ctx, ssopg.DirectorySourcePassAdvanceSQLForTest, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain only the exact settled generation successor", err)
		}
		generation.Version++
	}
	persist(nil, frontier)
	for index := 0; index < 8; index++ {
		next, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, scope, generation, frontier, page)
		if err != nil {
			t.Fatal("prepare genuine native User successor", err)
		}
		persist(&frontier, next)
		clear(frontier.Cursor)
		frontier = next
		if page.Complete {
			if len(page.Users) != 0 || frontier.Phase != "groups-start" || len(frontier.Cursor) != 0 || len(frontier.Terminal) == 0 {
				t.Fatal("terminal empty User page did not retain distinct Groups-start custody")
			}
			break
		}
		page, err = ssopg.DirectorySourcePassContinueUsersForTest(f.ctx, j.config.Source, scope, generation, frontier, budget)
		if err != nil {
			t.Fatal("continue using only original sealed User custody", err)
		}
	}
	if frontier.Phase != "groups-start" {
		t.Fatal("bounded fixture did not reach actual terminal Users")
	}
	defer clear(frontier.Terminal)
	frontier = ssopg.DirectorySourcePassTraversalStateForTest{}

	// Drop the in-memory frontier and reconstruct the native Groups facade. Only
	// the stored terminal can select the next lane; there is no fresh observation.
	stored := ssopg.DirectorySourcePassTraversalStateForTest{}
	var connectionVersion, epoch string
	if err := f.pool.Raw().QueryRow(f.ctx, ssopg.DirectorySourcePassReadSQLForTest,
		ssopg.DirectorySourcePassPlanKeyForTest(scope, generation)...).Scan(&connectionVersion, &epoch, &stored.ValidUntil, &stored.Phase, &stored.Cursor, &stored.Terminal); err != nil {
		t.Fatal("recover persisted terminal", err)
	}
	defer clear(stored.Terminal)
	stored.ConnectionVersion, err = strconv.ParseUint(connectionVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	stored.Epoch, err = strconv.ParseUint(epoch, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := scimpostgres.NewGroupsService(x.native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	first, proposed, err := ssopg.DirectorySourcePassGroupsForTest(f.ctx, fresh, scope, generation, stored, budget)
	if err != nil || first.Complete || len(first.Groups) != 1 || proposed.Phase != "groups" || len(proposed.Cursor) == 0 ||
		!bytes.Equal(proposed.Terminal, stored.Terminal) || !proposed.ValidUntil.Equal(bindings.ValidUntil) || first.Epoch.Revision != stored.Epoch {
		t.Fatal("stored original terminal did not select first Groups page", err)
	}
	defer clear(proposed.Cursor)
	repeated, retryProposal, err := ssopg.DirectorySourcePassGroupsForTest(f.ctx, fresh, scope, generation, stored, budget)
	if err != nil || !reflect.DeepEqual(first, repeated) || !bytes.Equal(retryProposal.Terminal, stored.Terminal) {
		t.Fatal("Groups-start retry skipped or renewed original first selection", err)
	}
	defer clear(retryProposal.Cursor)
	var version, state, phase string
	var pending, checkpoint []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state,source_pass_phase,pending_original,checkpoint
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(generation.ID)).Scan(&version, &state, &phase, &pending, &checkpoint); err != nil ||
		version != strconv.FormatUint(generation.Version, 10) || state != "running" || phase != "groups-start" || pending != nil || !bytes.Equal(checkpoint, generation.Checkpoint[:]) {
		t.Fatal("read/proposal advanced unsettled Groups effects or marked completion", err)
	}
}
