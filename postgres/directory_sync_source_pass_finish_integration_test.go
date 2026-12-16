//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const directorySourcePassFinishAction = "identity.sso.directory-sync.finish-source-pass"

// These are native finish-owner transaction tests, not production traversal
// composition tests. The explicit fixture-only frontier CAS below installs only
// proposals derived from actual bounded native pages after the real mixed batch
// settles. It does not claim that production page-to-settlement wiring exists.
func TestNativeDirectorySourcePassFinishCommitsExactGenerationAndReplaysOriginal(t *testing.T) {
	x := newDirectorySourcePassFinishJourney(t)
	prepareDirectorySourcePassFinishFrontier(t, &x)
	j, f := x.journey, x.journey.fixture.provider.f
	before := captureDirectorySourcePassFinishOwnedState(t, j)
	frontier := captureDirectorySourcePassFinishStoredFrontier(t, j)
	worker := retainedPendingMixedWorker(t, j, j.scope, j.config)
	result, err := worker.FinishSourcePass(f.ctx, x.generation.ID, x.generation.Provider)
	want := x.generation
	want.State, want.Version = ssopg.DirectorySyncFinished, x.generation.Version+1
	if err != nil || result.Generation != want || result.Completion.Outcome != identity.CommitOutcomeCommitted || result.Completion.Validate() != nil {
		t.Fatal("native finish did not commit the exact settled generation without inventing checkpoint progress", err)
	}
	binding := result.Completion.Binding
	if binding.CommandID == "" || binding.CommandID == j.generation.ID || binding.RecordID != string(j.generation.ID) ||
		binding.OperationID != directorySourcePassFinishAction || binding.SchemaID != "sso-directory-sync-source-pass-finish-v1" || binding.SchemaVersion != 1 ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.ActorID != directoryTestActor || binding.UserID != "" || binding.TenantID != j.scope.TenantID {
		t.Fatal("finish did not retain a distinct record-scoped native service command")
	}
	if result.Completion.Feature == nil || result.Completion.Feature.BeforeVersion != x.generation.Version || result.Completion.Feature.AfterVersion != want.Version {
		t.Fatal("finish receipt did not bind the exact aggregate version transition")
	}
	if status, err := j.fixture.sync.Status(f.ctx, j.generation.ID); err != nil || status != want {
		t.Fatal("safe terminal result differs from the native persisted generation", err)
	}
	if captureDirectorySourcePassFinishOwnedState(t, j) != before || captureDirectorySourcePassFinishStoredFrontier(t, j) != frontier {
		t.Fatal("finish changed original child-owned effects, source epoch, cutoff or retained frontier")
	}
	assertRetainedMixedOriginalEffects(t, j, 2)
	settled := captureDirectoryMixedDriftState(t, j)
	fresh := retainedPendingMixedWorker(t, j, j.scope, j.config)
	replay, err := fresh.FinishSourcePass(f.ctx, x.generation.ID, x.generation.Provider)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("fresh native finish retry replaced original terminal status or receipt", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, settled)

	// Original success is not current permission to disclose its receipt.
	*x.deny = true
	denied, err := fresh.FinishSourcePass(f.ctx, x.generation.ID, x.generation.Provider)
	if !errors.Is(err, sso.ErrForbidden) || denied.Generation != (ssopg.DirectorySyncGeneration{}) || denied.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("committed finish recovery bypassed current service authority", err)
	}
	if captureDirectorySourcePassFinishOwnedState(t, j) != before {
		t.Fatal("denied recovery changed the original child-owned aggregate")
	}
	if status, err := j.fixture.sync.Status(f.ctx, j.generation.ID); err != nil || status != want || captureDirectorySourcePassFinishStoredFrontier(t, j) != frontier {
		t.Fatal("denied recovery changed original terminal status, source epoch or cutoff", err)
	}

	// An already committed result uses current service authorization, not a
	// replacement source observation or a renewed original source deadline.
	waitForDirectorySourcePassExpiry(t, f.ctx, x.frontier.ValidUntil)
	if _, err := j.config.Source.PrepareDirectorySourcePassFinishCustody(f.ctx, x.frontier.Terminal); err == nil {
		t.Fatal("the same retained source custody still allows a new finish after its original deadline")
	}
	*x.deny = false
	settled = captureDirectoryMixedDriftState(t, j)
	afterExpiry, err := retainedPendingMixedWorker(t, j, j.scope, j.config).FinishSourcePass(f.ctx, x.generation.ID, x.generation.Provider)
	if err != nil || !reflect.DeepEqual(afterExpiry, result) {
		t.Fatal("authorized exact recovery after original expiry failed or returned a different completion", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, settled)
}

func TestNativeDirectorySourcePassFinishRefusesStillUnfinishedOrUnknownOriginal(t *testing.T) {
	t.Run("settled-children-without-exhausted-frontier", func(t *testing.T) {
		x := newDirectorySourcePassFinishJourney(t)
		assertDirectorySourcePassFinishRefusal(t, x.journey, sso.ErrDirectoryReconciliation)
	})
	t.Run("actual-lost-child-acknowledgement", func(t *testing.T) {
		j := newRetainedPendingMixedJourney(t)
		installDirectorySourcePassFinishFixtureSchema(t, j)
		configureDirectorySourcePassFinishPolicy(j, new(bool), &j)
		f := j.fixture.provider.f
		held, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
		if err != nil || held.State != ssopg.DirectorySyncReconciling || held.Checkpoint != j.generation.Checkpoint || held.ReadCount != 0 || held.AppliedCount != 0 {
			t.Fatal("fixture did not retain genuine unknown original custody", err)
		}
		assertRetainedMixedOriginalEffects(t, j, 1)
		assertDirectorySourcePassFinishRefusal(t, j, sso.ErrDirectoryReconciliation)
		assertRetainedMixedOriginalEffects(t, j, 1)
	})
}

func TestNativeDirectorySourcePassFinishRefusesSourceChangedAfterTerminal(t *testing.T) {
	x := newDirectorySourcePassFinishJourney(t)
	prepareDirectorySourcePassFinishFrontier(t, &x)
	j, f := x.journey, x.journey.fixture.provider.f
	directoryUserInventoryPageCreate(t, j.fixture, "FinishLaterNativeSourceUser")
	current, err := j.config.Source.ReadDirectorySourceEpoch(f.ctx, x.original)
	if err != nil || current.Revision <= x.frontier.Epoch || current.ConnectionVersion != x.frontier.ConnectionVersion ||
		current.Scope != x.scope || !time.Now().Before(x.frontier.ValidUntil) {
		t.Fatal("actual native source write did not independently advance the original epoch before expiry", err)
	}
	assertDirectorySourcePassFinishRefusal(t, j, sso.ErrForbidden)
}

func TestNativeDirectorySourcePassFinishRefusesGenuineExpiredOriginal(t *testing.T) {
	x := newDirectorySourcePassFinishJourney(t)
	prepareDirectorySourcePassFinishFrontier(t, &x)
	waitForDirectorySourcePassExpiry(t, x.journey.fixture.provider.f.ctx, x.frontier.ValidUntil)
	assertDirectorySourcePassFinishRefusal(t, x.journey, sso.ErrForbidden)
}

func waitForDirectorySourcePassExpiry(t *testing.T, ctx context.Context, cutoff time.Time) {
	t.Helper()
	delay := time.Until(cutoff) + 10*time.Millisecond
	if delay <= 0 || delay > 21*time.Second {
		t.Fatal("fixture did not retain the bounded actual native source deadline")
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("fixture expired before original source authority", ctx.Err())
	case <-timer.C:
	}
}

type directorySourcePassFinishJourney struct {
	journey    directoryMixedJourney
	generation ssopg.DirectorySyncGeneration
	scope      scim.Scope
	original   scimpostgres.DirectorySourceObservation
	frontier   ssopg.DirectorySourcePassTraversalStateForTest
	deny       *bool
}

func newDirectorySourcePassFinishJourney(t *testing.T) directorySourcePassFinishJourney {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil || len(history) == 0 {
		t.Fatal("load the actual native source epoch expansion", err)
	}
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	installRetainedMixedCustody(t, j)
	installDirectorySourcePassFinishFixtureSchema(t, j)
	deny := new(bool)
	configureDirectorySourcePassFinishPolicy(j, deny, &j)
	f := j.fixture.provider.f
	applied, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ApplyGeneration(f.ctx, j.request)
	if err != nil {
		t.Fatal("settle genuine original User/User/Group/role effects before finish setup", err)
	}
	j.assertSettled(t, applied)
	generation, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal("read the real settled mixed generation", err)
	}
	return directorySourcePassFinishJourney{journey: j, generation: generation, deny: deny,
		scope: scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
			ProviderID: string(generation.Provider), ConnectionID: j.scope.ConnectionID}}
}

func configureDirectorySourcePassFinishPolicy(original directoryMixedJourney, deny *bool, target *directoryMixedJourney) {
	prior := original.config.Authorization
	policy := directoryFinishOwnerPolicy{prior: prior, generation: original.generation.ID, tenant: original.scope.TenantID, deny: deny}
	target.config.Authorization = policy
	target.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
}

type directoryFinishOwnerPolicy struct {
	prior      authorization.Service
	generation identity.CommandID
	tenant     identity.TenantID
	deny       *bool
}

func (p directoryFinishOwnerPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if d.Request.Action != directorySourcePassFinishAction {
		return p.prior.Decide(ctx, d)
	}
	outcome := authorization.Deny
	if !*p.deny && d.Request.Tenant == authorization.TenantID(p.tenant) &&
		d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor &&
		d.Request.Resource.Type == "sso.directory-sync-generation" && d.Request.Resource.ID == authorization.ResourceID(p.generation) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

func installDirectorySourcePassFinishFixtureSchema(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	f := j.fixture.provider.f
	migrations, err := (ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(migrations) != 1 {
		t.Fatal("load actual native frontier expansion", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, migrations[0].UpSQL()); err != nil {
		t.Fatal("install native frontier expansion in the owned fixture", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// Fixture-only state preparation: proposals come from actual SCIM pages and
// native sealing, but this explicit CAS is not a production traversal producer.
// The finish method under test must read its own stored frontier, never these
// detached fixture values or a caller-provided completeness assertion.
func prepareDirectorySourcePassFinishFrontier(t *testing.T, x *directorySourcePassFinishJourney) {
	t.Helper()
	j, f := x.journey, x.journey.fixture.provider.f
	var err error
	x.original, err = j.config.Source.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := x.original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	page, err := j.config.Source.ReadDirectoryUserInventoryPage(f.ctx, x.original, budget)
	if err != nil || page.Epoch.Revision == 0 {
		t.Fatal("read genuine first User page for explicit fixture setup", err)
	}
	x.frontier = ssopg.DirectorySourcePassTraversalStateForTest{ConnectionVersion: bindings.ConnectionVersion, Epoch: page.Epoch.Revision,
		ValidUntil: bindings.ValidUntil, Phase: "users"}
	persistDirectorySourcePassFinishFixtureFrontier(t, x, nil, x.frontier)
	for reads := 0; reads < 8; reads++ {
		next, err := ssopg.DirectorySourcePassUsersSuccessorForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, page)
		if err != nil {
			t.Fatal("prepare actual native User successor/terminal for the fixture", err)
		}
		persistDirectorySourcePassFinishFixtureFrontier(t, x, &x.frontier, next)
		x.frontier = next
		if page.Complete {
			break
		}
		page, err = ssopg.DirectorySourcePassContinueUsersForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, budget)
		if err != nil {
			t.Fatal(err)
		}
	}
	if x.frontier.Phase != "groups-start" || len(x.frontier.Terminal) == 0 {
		t.Fatal("bounded actual User traversal did not mint native terminal custody")
	}
	for reads := 0; reads < 8; reads++ {
		page, next, err := ssopg.DirectorySourcePassGroupsForTest(f.ctx, j.config.Source, x.scope, x.generation, x.frontier, budget)
		if err != nil {
			t.Fatal("read actual native Groups under the same retained original", err)
		}
		persistDirectorySourcePassFinishFixtureFrontier(t, x, &x.frontier, next)
		x.frontier = next
		if page.Complete {
			break
		}
	}
	if x.frontier.Phase != "inventory-exhausted" || len(x.frontier.Cursor) != 0 || len(x.frontier.Terminal) == 0 || !x.frontier.ValidUntil.Equal(bindings.ValidUntil) {
		t.Fatal("bounded native pages did not produce the fixture's exact exhausted frontier")
	}
}

func persistDirectorySourcePassFinishFixtureFrontier(t *testing.T, x *directorySourcePassFinishJourney, before *ssopg.DirectorySourcePassTraversalStateForTest, next ssopg.DirectorySourcePassTraversalStateForTest) {
	t.Helper()
	var phase any
	var cursor, terminal []byte
	if before != nil {
		phase, cursor, terminal = before.Phase, before.Cursor, before.Terminal
	}
	args := append(ssopg.DirectorySourcePassPlanKeyForTest(x.scope, x.generation), strconv.FormatUint(next.ConnectionVersion, 10),
		strconv.FormatUint(next.Epoch, 10), next.ValidUntil, next.Phase, next.Cursor, phase, cursor, next.Terminal, terminal)
	f := x.journey.fixture.provider.f
	tag, err := f.pool.Raw().Exec(f.ctx, ssopg.DirectorySourcePassAdvanceSQLForTest, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture-only native frontier CAS did not retain the actual settled predecessor", err)
	}
	x.generation.Version++
}

func assertDirectorySourcePassFinishRefusal(t *testing.T, j directoryMixedJourney, want error) {
	t.Helper()
	f := j.fixture.provider.f
	before, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	owned := captureDirectorySourcePassFinishOwnedState(t, j)
	native := captureDirectorySourcePassFinishNativeGeneration(t, j)
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).FinishSourcePass(f.ctx, j.generation.ID, j.generation.Provider)
	if !errors.Is(err, want) || result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ineligible native finish disclosed terminal status or committed", err)
	}
	if after, err := j.fixture.sync.Status(f.ctx, j.generation.ID); err != nil || after != before || captureDirectorySourcePassFinishOwnedState(t, j) != owned ||
		captureDirectorySourcePassFinishNativeGeneration(t, j) != native {
		t.Fatal("refused finish advanced or changed the original generation/child effects", err)
	}
}

func captureDirectorySourcePassFinishNativeGeneration(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	var state map[string]json.RawMessage
	if err := json.Unmarshal([]byte(captureDirectoryMixedDriftState(t, j)), &state); err != nil {
		t.Fatal(err)
	}
	return string(state["generation"])
}

func captureDirectorySourcePassFinishOwnedState(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	var state map[string]json.RawMessage
	if err := json.Unmarshal([]byte(captureDirectoryMixedDriftState(t, j)), &state); err != nil {
		t.Fatal(err)
	}
	// A legitimate attempted finish may retain its own command or denial audit.
	// Neither is an original child-owned effect; exact replay checks them all.
	for _, key := range []string{"generation", "audits", "events", "commands", "claims"} {
		delete(state, key)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func captureDirectorySourcePassFinishStoredFrontier(t *testing.T, j directoryMixedJourney) string {
	t.Helper()
	f := j.fixture.provider.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(source_pass_connection_version::text,source_pass_epoch::text,
 source_pass_valid_until,source_pass_phase,source_pass_cursor,source_pass_terminal)::text
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}
