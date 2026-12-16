//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassAdvanceLeavesMappedActiveLocalOnlyMemberUnchanged(t *testing.T) {
	j, _ := newDiscoveredWithdrawalJourney(t)
	f := j.fixture.provider.f
	local, err := j.fixture.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: j.fixture.bearer, ResourceID: j.fixture.userID})
	if err != nil || local.Status != 200 {
		t.Fatal("read the independent local member's native source revision", err)
	}
	setDiscoveredSourceActive(t, j, j.fixture.userID, local.ETag, true)
	installDiscoveredWithdrawalProgressEpoch(t, j)
	x, page := openDirectorySourcePassUserSelection(t, &j)
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	for reads := 0; reads < 8; reads++ {
		if len(page.Users) != 1 || page.Complete {
			t.Fatal("bounded native fixture did not retain the current nonempty User page")
		}
		entry := page.Users[0]
		if entry.ResourceID == j.fixture.userID {
			advanceDirectorySourcePassLocalOnlyPage(t, &x, j, entry)
			return
		}
		// Only already-effective directory-owned rows are fixture setup. The
		// actual Local-only row is always submitted to the public operation.
		attribution := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, string(entry.UserID)).attribution
		if entry.State != scimpostgres.DirectoryMembershipUserActive || entry.UserID == "" ||
			!attribution.Membership.Member.Active || !attribution.Membership.ContributionActive || attribution.Local {
			t.Fatal("the fixture prefix is not an already-effective directory-owned User")
		}
		next, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, page)
		if err != nil {
			t.Fatal(err)
		}
		persistDirectorySourcePassFinishFixtureFrontier(t, &x, &x.frontier, next)
		x.frontier = next
		page, err = ssopg.DirectorySourcePassContinueUsersForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, budget)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("bounded native fixture did not reach its mapped active Local-only User")
}

func TestNativeDirectorySourcePassAdvanceSelectsOwnedUserWithdrawalFromNonemptyContinuation(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		name := "explicit-inactive"
		if deleted {
			name = "explicit-tombstone"
		}
		t.Run(name, func(t *testing.T) {
			x, j, entry := newDirectorySourcePassUserWithdrawalSelection(t, deleted)
			f := j.fixture.provider.f
			request := directorySourcePassAdvanceRequest(x)
			before := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, j.target)
			frontier := captureDirectorySourcePassFinishStoredFrontier(t, j.directoryMixedJourney)
			local := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, j.fixture.userID).attribution
			other := j.users[0]
			if other == j.target {
				other = j.users[1]
			}
			sibling := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, other).attribution

			// A native row without an explicitly mapped subject cannot become an
			// empty/no-effect page. The genuine source and frontier stay unchanged.
			ineligible := directorySourcePassUserSelectionWithoutTarget(t, j, other)
			unchanged := captureDirectoryMixedDriftState(t, j.directoryMixedJourney)
			denied, err := retainedPendingMixedWorker(t, j.directoryMixedJourney, j.scope, ineligible).AdvanceSourcePassPage(f.ctx, request)
			if err == nil || denied.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("an unmapped selected User was discarded as an empty/no-effect page")
			}
			assertDirectoryMixedDriftUnchanged(t, j.directoryMixedJourney, unchanged)

			loss, fault := providerLossService(t, f, j.fixture.provider.config, "UPDATE organization.directory_membership_grants")
			loss, err = loss.ForOrganization(string(j.scope.OrganizationID))
			if err != nil {
				t.Fatal(err)
			}
			admin, err := loss.DirectorySync(j.scope.ConnectionID, directoryAdminPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			worker, err := admin.WithRetainedMixedChildren(j.config)
			if err != nil {
				t.Fatal(err)
			}
			partial, err := worker.AdvanceSourcePassPage(f.ctx, request)
			if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) ||
				partial.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("selected User withdrawal did not retain its actual lost-acknowledgement original", err)
			}
			held := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, j.target)
			if held.generation.State != ssopg.DirectorySyncReconciling || held.generation.Version != before.generation.Version+1 ||
				held.generation.Checkpoint != before.generation.Checkpoint || held.generation.ReadCount != before.generation.ReadCount ||
				held.generation.AppliedCount != before.generation.AppliedCount || held.generation.RejectedCount != before.generation.RejectedCount ||
				held.attribution.Membership.ContributionActive || held.commands != before.commands+1 || held.claims != before.claims+1 ||
				captureDirectorySourcePassFinishStoredFrontier(t, j.directoryMixedJourney) != frontier {
				t.Fatal("unsettled User child advanced the checkpoint, counts or selected frontier")
			}
			child := directorySourcePassSelectedUserReceipt(t, j, entry)
			state := sso.DirectoryUserInactive
			if deleted {
				state = sso.DirectoryUserDeleted
			}
			delta, err := sso.NewDirectoryUserDeprovisionDelta(child.Binding.CommandID, entry.ResourceID, string(entry.Revision), state)
			if err != nil {
				t.Fatal(err)
			}
			batch := j.batch
			batch.PredecessorCheckpoint, batch.Deltas = before.generation.Checkpoint, []sso.DirectoryDelta{delta}
			mapped, err := j.config.Mapping.MapDirectoryMixedDelta(batch)
			if err != nil || len(mapped.Children) != 1 {
				t.Fatal("the selected original was not admitted by the existing explicit User mapping", err)
			}
			original, err := sso.NewDirectoryApplyResult(batch, []sso.Completion{child})
			if err != nil || original.Checkpoint == ([32]byte{}) {
				t.Fatal("actual original child did not commit the exact selected native revision", err)
			}
			result, err := retainedPendingMixedWorker(t, j.directoryMixedJourney, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
			if err != nil {
				t.Fatal("reconstructed Advance did not settle the same nonempty original User page", err)
			}
			assertDirectorySourcePassAdvanceReceipt(t, result, request.GenerationID, held.generation.Version)
			after := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, j.target)
			if after.generation.State != ssopg.DirectorySyncRunning || after.generation.Version != before.generation.Version+2 ||
				after.generation.Checkpoint != original.Checkpoint || after.generation.ReadCount != before.generation.ReadCount+1 ||
				after.generation.AppliedCount != before.generation.AppliedCount+1 || after.generation.RejectedCount != before.generation.RejectedCount ||
				after.attribution != held.attribution || after.attribution.Local || after.attribution.Membership.Member.Active ||
				after.commands != held.commands+1 || after.claims != held.claims+1 || after.audits != held.audits+1 || after.events != held.events+1 ||
				directorySourcePassSelectedUserReceipt(t, j, entry).Binding != child.Binding {
				t.Fatal("User page recovery repeated a child effect or lost the exact original selection")
			}
			next := directorySourcePassAdvanceFrontier(t, j.directoryMixedJourney, after.generation)
			if next.Phase != "users" || len(next.Cursor) == 0 || reflect.DeepEqual(next.Cursor, x.frontier.Cursor) ||
				next.ConnectionVersion != x.frontier.ConnectionVersion || next.Epoch != x.frontier.Epoch || !next.ValidUntil.Equal(x.frontier.ValidUntil) {
				t.Fatal("nonempty User settlement skipped to Groups, changed the epoch or renewed custody")
			}
			if got := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, j.fixture.userID).attribution; !got.Local || got.Membership != local.Membership {
				t.Fatal("selected withdrawal changed the independent local member")
			}
			if got := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, other).attribution; got.Membership != sibling.Membership || !got.Membership.ContributionActive {
				t.Fatal("selected withdrawal changed another explicitly mapped source User")
			}
			assertDiscoveredWithdrawalProgressCustodyCleared(t, j)
			stable := captureDirectoryMixedDriftState(t, j.directoryMixedJourney)
			replay, err := retainedPendingMixedWorker(t, j.directoryMixedJourney, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
			if err != nil || !reflect.DeepEqual(replay, result) {
				t.Fatal("nonempty User retry did not recover its exact original Advance", err)
			}
			assertDirectoryMixedDriftUnchanged(t, j.directoryMixedJourney, stable)
		})
	}
}

func newDirectorySourcePassUserWithdrawalSelection(t *testing.T, deleted bool) (directorySourcePassFinishJourney, discoveredWithdrawalJourney, scimpostgres.DirectoryUserInventoryEntry) {
	t.Helper()
	j, _ := newDiscoveredWithdrawalJourney(t)
	selected := 0
	if j.users[1] > j.users[0] {
		selected = 1
	}
	j.target = j.users[selected]
	f := j.fixture.provider.f
	local, err := j.fixture.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: j.fixture.bearer, ResourceID: j.fixture.userID})
	if err != nil || local.Status != 200 {
		t.Fatal("read the independent local member's native source revision", err)
	}
	setDiscoveredSourceActive(t, j, j.fixture.userID, local.ETag, true)
	installDiscoveredWithdrawalProgressEpoch(t, j)
	withdrawDiscoveredSource(t, j, j.revisions[selected], deleted)
	x, page := openDirectorySourcePassUserSelection(t, &j)
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	for reads := 0; reads < 8; reads++ {
		if len(page.Users) != 1 || page.Complete {
			t.Fatal("bounded native fixture did not retain one nonterminal User row")
		}
		entry := page.Users[0]
		if entry.ResourceID == j.target {
			want := scimpostgres.DirectoryMembershipUserInactive
			if deleted {
				want = scimpostgres.DirectoryMembershipUserDeleted
			}
			if reads == 0 || len(x.frontier.Cursor) == 0 || entry.State != want || entry.Revision == "" || entry.UserID != identity.UserID(j.target) {
				t.Fatal("selected continuation lost its exact native withdrawn state, revision or mapped subject")
			}
			j.generation = x.generation
			x.journey = j.directoryMixedJourney
			return x, j, entry
		}
		if entry.State != scimpostgres.DirectoryMembershipUserActive || entry.UserID == "" {
			t.Fatal("the fixture prefix contains an ineligible or incomplete source row")
		}
		attribution := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, string(entry.UserID)).attribution
		if !attribution.Membership.Member.Active || !attribution.Local && !attribution.Membership.ContributionActive {
			t.Fatal("the fixture prefix contains an unsettled membership effect")
		}
		if attribution.Local && !attribution.Membership.ContributionActive {
			advanceDirectorySourcePassLocalOnlyPage(t, &x, j, entry)
		} else {
			// Existing directory-owned active prefixes remain fixture setup;
			// only the Local-only policy is changed by this acceptance case.
			next, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, page)
			if err != nil {
				t.Fatal(err)
			}
			persistDirectorySourcePassFinishFixtureFrontier(t, &x, &x.frontier, next)
			x.frontier = next
		}
		page, err = ssopg.DirectorySourcePassContinueUsersForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, budget)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("bounded native fixture did not reach its selected owned withdrawal")
	return x, j, scimpostgres.DirectoryUserInventoryEntry{}
}

func openDirectorySourcePassUserSelection(t *testing.T, j *discoveredWithdrawalJourney) (directorySourcePassFinishJourney, scimpostgres.DirectoryUserInventoryPage) {
	t.Helper()
	f := j.fixture.provider.f
	installDirectorySourcePassFinishFixtureSchema(t, j.directoryMixedJourney)
	if _, err := j.fixture.sync.CancelExact(f.ctx, j.generation.ID, j.generation.Version); err != nil {
		t.Fatal("close only the settled ordinary setup generation", err)
	}
	selected, err := j.fixture.sync.WithSCIMSourcePass(j.config.Source)
	if err != nil {
		t.Fatal(err)
	}
	started, err := selected.Start(f.ctx, directorySelectedStartRequest(t, j.fixture, "advance-user-selection"))
	if err != nil || started.Completion.Validate() != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted ||
		started.Generation.State != ssopg.DirectorySyncRunning || started.Generation.ID == j.generation.ID {
		t.Fatal("public Start did not retain the genuine first-page User selector", err)
	}
	j.generation = started.Generation
	j.batch.Generation, j.batch.PredecessorCheckpoint = j.generation.Number, j.generation.Checkpoint
	j.request.GenerationID, j.request.PredecessorCheckpoint = j.generation.ID, j.generation.Checkpoint
	policy := directorySourcePassAdvancePolicy{prior: j.config.Authorization, tenant: j.scope.TenantID, generation: j.generation.ID}
	j.config.Authorization = policy
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
	frontier := directorySourcePassAdvanceFrontier(t, j.directoryMixedJourney, j.generation)
	if frontier.Phase != "users-start" || len(frontier.Cursor) == 0 || len(frontier.Terminal) != 0 {
		t.Fatal("User selection requires the genuine sealed before-first frontier")
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	page, err := j.config.Source.ReadSealedDirectoryUserInventoryStart(f.ctx, frontier.Cursor, budget)
	if err != nil || page.Epoch.ConnectionVersion != frontier.ConnectionVersion || page.Epoch.Revision != frontier.Epoch {
		t.Fatal("read the original selected User start without renewing source custody", err)
	}
	return directorySourcePassFinishJourney{journey: j.directoryMixedJourney, generation: j.generation,
		scope: j.fixture.scope, frontier: frontier}, page
}

func advanceDirectorySourcePassLocalOnlyPage(t *testing.T, x *directorySourcePassFinishJourney, j discoveredWithdrawalJourney, entry scimpostgres.DirectoryUserInventoryEntry) {
	t.Helper()
	f := j.fixture.provider.f
	before := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, string(entry.UserID))
	if entry.ResourceID != j.fixture.userID || entry.UserID != identity.UserID(j.fixture.userID) ||
		entry.State != scimpostgres.DirectoryMembershipUserActive || !before.attribution.Local ||
		!before.attribution.Membership.Member.Active || before.attribution.Membership.ContributionActive || before.generation != x.generation {
		t.Fatal("Local-only acceptance requires the exact active mapped member and current dry predecessor")
	}
	children := directorySourcePassAdvanceChildren(t, j.directoryMixedJourney)
	owned := captureDirectorySourcePassFinishOwnedState(t, j.directoryMixedJourney)
	predecessor := x.frontier
	request := directorySourcePassAdvanceRequest(*x)
	result, err := retainedPendingMixedWorker(t, j.directoryMixedJourney, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("public Advance did not settle the genuine active Local-only User page without takeover", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, result, request.GenerationID, before.generation.Version)
	after := captureDirectoryUserDriftState(t, j.fixture, j.generation.ID, string(entry.UserID))
	want := before.generation
	want.Version++
	if after.generation != want || after.attribution != before.attribution || after.grants != before.grants || after.active != before.active ||
		after.commands != before.commands+1 || after.claims != before.claims+1 || after.audits != before.audits+1 || after.events != before.events+1 ||
		directorySourcePassAdvanceChildren(t, j.directoryMixedJourney) != children ||
		captureDirectorySourcePassFinishOwnedState(t, j.directoryMixedJourney) != owned {
		t.Fatal("Local-only selection changed local access, created a child/source grant or counted an effect")
	}
	next := directorySourcePassAdvanceFrontier(t, j.directoryMixedJourney, after.generation)
	if next.Phase != "users" || len(next.Cursor) == 0 || reflect.DeepEqual(next.Cursor, predecessor.Cursor) ||
		next.ConnectionVersion != predecessor.ConnectionVersion || next.Epoch != predecessor.Epoch || !next.ValidUntil.Equal(predecessor.ValidUntil) {
		t.Fatal("Local-only structural advancement changed its original source cutoff or logical lane")
	}
	stable := captureDirectoryMixedDriftState(t, j.directoryMixedJourney)
	replay, err := retainedPendingMixedWorker(t, j.directoryMixedJourney, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("Local-only retry did not recover its exact original no-child receipt", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j.directoryMixedJourney, stable)
	x.generation, x.frontier = after.generation, next
}

func directorySourcePassUserSelectionWithoutTarget(t *testing.T, j discoveredWithdrawalJourney, other string) ssopg.DirectorySyncMixedConfig {
	t.Helper()
	members := []scimorganization.DirectoryMemberUserMapping{{MemberID: other, UserID: identity.UserID(other)}}
	users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{TenantID: j.scope.TenantID,
		OrganizationID: j.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: j.scope.ConnectionID,
		MappingVersion: 1, Members: members, AllowAdmission: true, AllowWithdrawal: true})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{TenantID: j.scope.TenantID,
		OrganizationID: j.scope.OrganizationID, ProviderID: j.generation.Provider, ConnectionID: j.scope.ConnectionID,
		MappingVersion: 1, Members: members, Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: j.fixture.groupID, TeamID: directoryTestTeam}}})
	if err != nil {
		t.Fatal(err)
	}
	config := j.config
	config.Mapping, err = scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: users, Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func directorySourcePassSelectedUserReceipt(t *testing.T, j discoveredWithdrawalJourney, entry scimpostgres.DirectoryUserInventoryEntry) sso.Completion {
	t.Helper()
	f := j.fixture.provider.f
	var encoded []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND state='committed'`,
		string(j.scope.TenantID), sso.DirectoryUserDeprovisionOperation().OperationID).Scan(&encoded); err != nil {
		t.Fatal("observe the sole original committed selected User receipt", err)
	}
	var child identity.CommandResult
	if json.Unmarshal(encoded, &child) != nil || child.Validate() != nil || child.Outcome != identity.CommitOutcomeCommitted ||
		child.Binding.UserID != entry.UserID || child.Binding.ActorID != directoryTestActor || child.Binding.ActorKind != authorization.SubjectServiceAccount ||
		child.Binding.OperationID != sso.DirectoryUserDeprovisionOperation().OperationID {
		t.Fatal("the selected original receipt lost its explicitly mapped User subject or native service authority")
	}
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2`,
		string(j.scope.TenantID), sso.DirectoryUserDeprovisionOperation().OperationID).Scan(&count); err != nil || count != 1 {
		t.Fatal("selected withdrawal created more than its sole original child", err)
	}
	return child
}
