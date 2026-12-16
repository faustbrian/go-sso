//go:build integration

package postgres_test

import (
	"context"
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
	"github.com/jackc/pgx/v5"
)

func TestNativeDirectorySourcePassRetainedGroupWithdrawalRestartsExactSecondPage(t *testing.T) {
	x := newDirectorySourcePassRetainedGroupFixture(t)
	j, f := x.journey, x.journey.fixture.provider.f
	// This public consumer assertion keeps the pre-implementation witness
	// executable: failure is the absent selected profile, not a compile error.
	selector, ok := any(j.fixture.sync).(interface {
		WithSCIMSourcePassGroupWithdrawal(*scimpostgres.GroupsService) (*ssopg.DirectorySyncService, error)
	})
	if !ok {
		t.Fatal("native Start cannot explicitly select retained ordinary Group withdrawal")
	}
	installDirectorySourcePassRetainedGroupSchema(t, j)
	local, err := j.fixture.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: j.fixture.bearer, ResourceID: j.fixture.userID})
	if err != nil || local.Status != 200 {
		t.Fatal(err)
	}
	setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.fixture.userID, local.ETag, true)
	selected, err := selector.WithSCIMSourcePassGroupWithdrawal(j.config.Source)
	if err != nil {
		t.Fatal(err)
	}
	started, err := selected.Start(f.ctx, x.start)
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || started.Generation.ID == j.generation.ID {
		t.Fatal("select the next native generation without replacing its predecessor", err)
	}
	j.generation = started.Generation
	denyFinish := false
	var policy authorization.Service = directoryFinishOwnerPolicy{
		prior:  directorySourcePassAdvancePolicy{prior: j.config.Authorization, tenant: j.scope.TenantID, generation: j.generation.ID},
		tenant: j.scope.TenantID, generation: j.generation.ID, deny: &denyFinish,
	}
	j.config.Authorization = policy
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
	original := directorySourcePassAdvanceFrontier(t, j, j.generation)
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: j.generation.ID, ProviderID: j.generation.Provider,
		ExpectedVersion: j.generation.Version, UserBudget: budget, GroupBudget: budget, MaximumEdges: 128}
	// Users and positive Groups must settle before the retained phase begins.
	for page := 0; page < 8; page++ {
		current, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
		if err != nil {
			t.Fatal(err)
		}
		frontier := directorySourcePassAdvanceFrontier(t, j, current)
		if frontier.Phase == "retained-groups-start" {
			break
		}
		if page == 7 || frontier.Phase == "inventory-exhausted" {
			t.Fatal("selected pass bypassed the required retained-parent phase")
		}
		request.ExpectedVersion = current.Version
		if _, err := discoveredGroupWithdrawalWorker(t, j, f.pool).AdvanceSourcePassPage(f.ctx, request); err != nil {
			t.Fatal("settle the existing positive pass first", err)
		}
	}
	// Keep incumbent positive admission unchanged. Only the retained phase adds
	// the existing inventory permission with its own exact resource contract.
	policy = directorySourcePassRetainedGroupPolicy(t, j, policy)
	j.config.Authorization = policy
	before, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	preserved := discoveredGroupWithdrawalPreservedState(t, j)
	request.ExpectedVersion = before.Version
	first, err := discoveredGroupWithdrawalWorker(t, j, f.pool).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("advance only the 128 legacy retained parents", err)
	}
	firstState, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil || firstState.Checkpoint != before.Checkpoint || firstState.AppliedCount != before.AppliedCount {
		t.Fatal("unattributed first page invented effects", err)
	}
	continuation := directorySourcePassAdvanceFrontier(t, j, firstState)
	if continuation.Phase != "retained-groups" || len(continuation.Cursor) == 0 || continuation.Epoch != original.Epoch ||
		continuation.ConnectionVersion != original.ConnectionVersion || !continuation.ValidUntil.Equal(original.ValidUntil) {
		t.Fatal("first page did not retain the bounded original continuation and source cutoff")
	}
	if _, err := discoveredGroupWithdrawalWorker(t, j, f.pool).FinishSourcePass(f.ctx, j.generation.ID, j.generation.Provider); err == nil {
		t.Fatal("Finish certified a selected pass before retained-parent exhaustion")
	}
	request.ExpectedVersion = first.Completion.Feature.AfterVersion
	loss, fault := providerLossPool(t, f, "UPDATE organization.directory_team_grants")
	unknown, err := discoveredGroupWithdrawalWorker(t, j, loss).AdvanceSourcePassPage(f.ctx, request)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || unknown.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("second-page child ambiguity did not retain an unresolved original", err)
	}
	held := captureDirectorySourcePassFinishStoredFrontier(t, j)
	var marker, wire, pageMarker []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,pending_original,source_pass_pending_page
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&marker, &wire, &pageMarker); err != nil || len(marker) != 32 || len(wire) == 0 || !reflect.DeepEqual(marker, pageMarker) {
		t.Fatal("unknown child lost the exact sealed page hold", err)
	}
	defer clear(wire)
	pageReads := 0
	pool := pagedDiscoveredGroupTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
		if isPagedDiscoveredGroupInventoryRead(query) {
			pageReads++
		}
	})
	result, err := discoveredGroupWithdrawalWorker(t, j, pool).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || result.Completion.Outcome != identity.CommitOutcomeCommitted || pageReads != 0 {
		t.Fatal("fresh worker did not recover exact held second page before inventory reads", err, pageReads)
	}
	if held == captureDirectorySourcePassFinishStoredFrontier(t, j) || discoveredGroupWithdrawalPreservedState(t, j) != preserved {
		t.Fatal("settlement failed to advance its original page or changed unrelated permissions")
	}
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active FROM organization.directory_team_grants WHERE group_id=$1`, j.groups[0]).Scan(&active); err != nil || active {
		t.Fatal("matching source-owned ordinary contribution remained active", err)
	}
	finished, err := discoveredGroupWithdrawalWorker(t, j, f.pool).FinishSourcePass(f.ctx, j.generation.ID, j.generation.Provider)
	if err != nil || finished.Generation.State != ssopg.DirectorySyncFinished {
		t.Fatal("exhausted selected pass could not finish", err)
	}
	final := directorySourcePassAdvanceFrontier(t, j, finished.Generation)
	if final.Epoch != original.Epoch || !final.ValidUntil.Equal(original.ValidUntil) {
		t.Fatal("restart or finalization renewed original source authority")
	}
}

// Advance and retained inspection are different existing authorization
// contracts. In particular, inspection requires applyDecision's resource and
// mapping attribute; accepting a renamed Advance decision would hide a denial
// real consumers must enforce.
func directorySourcePassRetainedGroupPolicy(t *testing.T, j directoryMixedJourney, prior authorization.Service) directoryServicePolicy {
	t.Helper()
	return directoryServicePolicy(func(d authorization.DecisionContext) bool {
		if d.Request.Action != retainedMemberInspectionAction {
			decision, err := prior.Decide(j.fixture.provider.f.ctx, d)
			return err == nil && decision.Outcome == authorization.Allow
		}
		attributes := authorization.Attributes{
			"sso.organization":    authorization.StringValue(string(j.scope.OrganizationID)),
			"sso.provider":        authorization.StringValue(string(j.generation.Provider)),
			"sso.connection":      authorization.StringValue(j.scope.ConnectionID),
			"sso.mapping-version": authorization.StringValue(strconv.FormatUint(j.generation.MappingVersion, 10)),
		}
		allowed := d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor &&
			d.Request.Tenant == authorization.TenantID(j.scope.TenantID) && d.Request.Resource.ID == authorization.ResourceID(j.generation.ID) &&
			d.Request.Resource.Type == "sso.directory-generation" && reflect.DeepEqual(d.Request.Resource.Attributes, attributes)
		if !allowed {
			_, hasMapping := d.Request.Resource.Attributes["sso.mapping-version"]
			t.Logf("retained inspection rejected resource_type=%s mapping_version_present=%t", d.Request.Resource.Type, hasMapping)
		}
		return allowed
	})
}

func installDirectorySourcePassRetainedGroupSchema(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 703}).Load(t.Context())
	if err != nil || len(history) == 0 {
		t.Fatal(err)
	}
	f := j.fixture.provider.f
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install native source epoch expansion", err)
	}
	installDirectorySourcePassFinishFixtureSchema(t, j)
	withdrawal, err := (ssopg.DirectorySyncSourcePassGroupWithdrawalMigrationSource{Version: 704, ValidationVersion: 705}).Load(f.ctx)
	if err != nil || len(withdrawal) != 2 {
		t.Fatal("load selected withdrawal expansion", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, withdrawal[0].UpSQL()); err != nil {
		t.Fatal("install selected withdrawal expansion", err)
	}
	var validated bool
	constraint := `SELECT convalidated FROM pg_constraint WHERE conrelid='sso_providers.directory_sync_generations'::regclass
 AND conname='sso_directory_source_pass_frontier_shape'`
	if err := f.pool.Raw().QueryRow(f.ctx, constraint).Scan(&validated); err != nil || validated {
		t.Fatal("metadata expansion scanned populated history instead of retaining NOT VALID", err)
	}
	// Each Exec commits its own phase; validation must not retain the initial
	// ALTER lock across its historical scan.
	if _, err := f.pool.Raw().Exec(f.ctx, withdrawal[1].UpSQL()); err != nil {
		t.Fatal("validate selected withdrawal constraint in a separate later phase", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, constraint).Scan(&validated); err != nil || !validated {
		t.Fatal("separate validation did not validate the actual populated constraint", err)
	}
}
