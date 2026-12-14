//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestNativeDirectoryMixedDiscoveredWithdrawalPagesFindLaterTombstoneAndRecoverOriginal(t *testing.T) {
	j, _ := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	selected := 0
	if j.users[1] > j.users[0] {
		selected = 1
	}
	j.target = j.users[selected]
	other := j.users[1-selected]
	installDiscoveredWithdrawalProgressEpoch(t, j)
	withdrawDiscoveredSource(t, j, j.revisions[selected], true)
	budget := scim.SnapshotBudget{Resources: 1, Bytes: scim.DefaultLimits().SnapshotBytes}
	original, err := x.groups.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal(err)
	}
	first, err := x.groups.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
	if err != nil || len(first.Users) != 1 || first.Complete || first.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) ||
		first.Users[0].ResourceID == j.target || first.Users[0].State == scimpostgres.DirectoryMembershipUserInactive ||
		first.Users[0].State == scimpostgres.DirectoryMembershipUserDeleted {
		t.Fatal("the first actual full native page must have no explicitly withdrawn candidate", err)
	}
	target, err := x.groups.ReadDirectoryUsersByResourceIDs(f.ctx, original, first.Epoch, []string{j.target}, budget)
	if err != nil || !target.Complete || len(target.Users) != 1 || target.Users[0].State != scimpostgres.DirectoryMembershipUserDeleted {
		t.Fatal("a later native page must retain the exact mapped tombstone revision", err)
	}
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	local := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
	sibling := captureDirectoryUserDriftState(t, x, j.generation.ID, other).attribution
	ordinary := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	assertDiscoveredWithdrawalRefused(t, ordinary, f.ctx, j.generation.Provider, budget, sso.ErrDirectoryReconciliation)
	assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
	if result, err := ordinary.ApplyDiscoveredWithdrawalPages(f.ctx, j.generation.Provider, budget, 1); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("a bounded ineligible first page must not invent withdrawal or whole-directory convergence", err)
	}
	assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
	loss, fault := providerLossPool(t, f, "UPDATE organization.directory_membership_grants")
	losing := discoveredWithdrawalWorker(t, j, loss, j.config)
	uncertain, err := losing.ApplyDiscoveredWithdrawalPages(f.ctx, j.generation.Provider, budget, 4)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown ||
		uncertain.ChildOutcomes[0].Binding.UserID != identity.UserID(j.target) || uncertain.Checkpoint != ([32]byte{}) {
		t.Fatal("later-page discovery must retain and execute only the genuine mapped tombstone before losing its acknowledgement", err)
	}
	held := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	if held.generation.State != ssopg.DirectorySyncReconciling || held.generation.Checkpoint != before.generation.Checkpoint ||
		held.generation.AppliedCount != before.generation.AppliedCount || held.attribution.Membership.ContributionActive ||
		held.commands != before.commands+1 || held.claims != before.claims+1 {
		t.Fatal("the unknown later-page child must retain its exact original without checkpoint progress")
	}
	retainedDiscoveredWithdrawalDigest(t, j)
	fresh := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	recovered, err := fresh.ApplyDiscoveredWithdrawalPages(f.ctx, j.generation.Provider, budget, 1)
	if err != nil || len(recovered.ChildOutcomes) != 1 || recovered.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		recovered.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding {
		t.Fatal("a recreated worker must recover the retained later-page original before considering its smaller selection bound", err)
	}
	assertDiscoveredWithdrawalProgressCheckpoint(t, j, recovered, before.generation.Checkpoint, target.Users[0])
	after := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	localAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
	siblingAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, other).attribution
	if after.generation.State != ssopg.DirectorySyncRunning || after.generation.Version != before.generation.Version+2 ||
		after.generation.Checkpoint != recovered.Checkpoint || after.generation.ReadCount != before.generation.ReadCount+1 ||
		after.generation.AppliedCount != before.generation.AppliedCount+1 || after.generation.RejectedCount != before.generation.RejectedCount ||
		after.attribution != held.attribution || after.commands != held.commands || after.claims != held.claims ||
		after.audits != held.audits || after.events != held.events || localAfter.Membership != local.Membership ||
		!localAfter.Local || siblingAfter.Membership != sibling.Membership || !siblingAfter.Membership.ContributionActive {
		t.Fatal("paged original recovery must settle once while preserving unrelated source and local membership")
	}
	assertDiscoveredWithdrawalProgressCustodyCleared(t, j)
	if result, err := fresh.ApplyDiscoveredWithdrawalPages(f.ctx, j.generation.Provider, budget, 4); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("no eligible User in the bounded traversal must remain a refusal, not generation completion", err)
	}
	assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, after)
}

func installDiscoveredWithdrawalProgressEpoch(t *testing.T, j discoveredWithdrawalJourney) {
	t.Helper()
	f := j.fixture.provider.f
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	epoch, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 701}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := (ssopg.DirectorySyncMixedCustodyMigrationSource{Version: 700}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := append(append(migrationList(nil), j.fixture.generationHistory...), custody...)
	history = append(history, epoch[len(epoch)-1])
	configuration, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	configuration.Database = f.database
	db := stdlib.OpenDB(*configuration)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("install the existing native source-epoch expansion after the exact retained history", err)
	}
}
