//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

const directoryGroupInventoryInspectionAction = "identity.sso.directory-sync-inspect-group-inventory-drift"

func directoryGroupInventoryPolicy(x directoryGroupApplyFixture) directoryGroupPolicy {
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.scope.TenantID) && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
			d.Request.Subject.ID == directoryTestActor && d.Request.Action == directoryGroupInventoryInspectionAction && d.Request.Resource.Type == "sso.directory-generation"
	})
	return func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	}
}

func directoryGroupInventoryInspector(t *testing.T, x directoryGroupApplyFixture, pool *database.Pool, config ssopg.DirectorySyncGroupEdgesConfig) *ssopg.DirectoryGroupSyncService {
	t.Helper()
	provider := x.provider.config
	service, err := ssopg.NewDirectoryGroupSyncService(pool, ssopg.DirectoryGroupSyncConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ConnectionID: x.scope.ConnectionID,
		Clock: provider.Clock, MaximumDuration: provider.MaximumDuration, PolicyID: provider.PolicyID, PolicyVersion: provider.PolicyVersion, Coordinator: provider.Coordinator,
	}, config)
	if err != nil {
		t.Fatal("construct positive inventory inspection with native owners", err)
	}
	return service
}

func directoryGroupInventoryRequest(generation ssopg.DirectorySyncGeneration) ssopg.DirectoryGroupInventoryDriftRequest {
	budget := scim.SnapshotBudget{Resources: 128, Bytes: scim.DefaultLimits().SnapshotBytes}
	return ssopg.DirectoryGroupInventoryDriftRequest{GenerationID: generation.ID, ProviderID: generation.Provider, MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: generation.Checkpoint, GroupBudget: budget, UserBudget: budget, MaximumEdges: 128}
}

func directoryGroupInventoryActiveUser(t *testing.T, x directoryGroupApplyFixture) {
	t.Helper()
	f := x.provider.f
	user, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID, IfMatch: user.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)}); err != nil {
		t.Fatal("establish explicit current activity for positive source inspection", err)
	}
}

func TestNativeDirectoryGroupInventoryDriftDiscoversPositiveEdgesAndOrdinaryApplyConverges(t *testing.T) {
	multi := newDirectoryMultiEdgeFixture(t)
	x, f := multi.fixture, multi.fixture.provider.f
	directoryGroupInventoryActiveUser(t, x)
	nested, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupPatch, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag,
		IdempotencyKey: "positive-inventory-nested-reference", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"type":"Group","value":"` + multi.secondGroupID + `"}]}]}`)})
	if err != nil {
		t.Fatal("add an actual nested Group reference without flattening it", err)
	}
	config := multi.config
	config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
	inspector := directoryGroupInventoryInspector(t, x, f.pool, config)
	request := directoryGroupInventoryRequest(multi.generation)
	request.MaximumEdges = 2
	request.GroupBudget.Resources, request.UserBudget.Resources = 2, 1
	before := captureDirectoryBatchDriftState(t, multi)
	for _, knownTarget := range []*ssopg.DirectoryGroupSyncService{multi.worker, directoryDriftInspector(t, x)} {
		if report, err := knownTarget.ObserveInventoryDrift(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
			t.Fatal("ordinary Apply or target-known inspection authorized source enumeration", err)
		}
	}
	assertDirectoryBatchDriftUnchanged(t, multi, before)
	assertReport := func(report ssopg.DirectoryGroupInventoryDrift, kind scimorganization.DirectoryMembershipDriftKind, count int) {
		t.Helper()
		if !report.Complete || len(report.Memberships) != count {
			t.Fatal("positive direct references were missing, flattened or returned as a prefix")
		}
		for i, entry := range report.Memberships {
			if entry.Disposition != ssopg.DirectoryGroupInventoryMapped || entry.MemberResourceID != x.userID || entry.User.ResourceID != x.userID ||
				entry.User.UserID != identity.UserID(x.userID) || entry.TeamID != directoryTestTeam || entry.GroupRevision == "" || entry.GroupGeneration == 0 || entry.GroupCommandID == "" ||
				entry.Drift != (scimorganization.DirectoryMembershipDrift{Kind: kind, LocalGrant: true}) ||
				entry.GroupID != x.groupID && entry.GroupID != multi.secondGroupID {
				t.Fatal("positive drift lost exact source identity, native revision, mapping or independent local grant")
			}
			if i > 0 && report.Memberships[i-1].GroupID >= entry.GroupID {
				t.Fatal("positive preview lost stable source Group order")
			}
		}
	}
	missing, err := inspector.ObserveInventoryDrift(f.ctx, request)
	if err != nil {
		t.Fatal("discover positive direct User refs without supplied IDs or deltas", err)
	}
	assertReport(missing, scimorganization.DirectoryMembershipDriftMissingSourceGrant, 2)
	assertDirectoryBatchDriftUnchanged(t, multi, before)
	for _, edit := range []func(*ssopg.DirectoryGroupInventoryDriftRequest){
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.MaximumEdges = 1 },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.GroupBudget.Resources = 1 },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.UserBudget.Bytes = 1 },
	} {
		over := request
		edit(&over)
		if report, err := inspector.ObserveInventoryDrift(f.ctx, over); err != nil || report.Complete || report.Memberships != nil {
			t.Fatal("source or direct-candidate budget excess disclosed a usable prefix", err)
		}
		assertDirectoryBatchDriftUnchanged(t, multi, before)
	}
	applied, err := multi.worker.Apply(f.ctx, multi.generation.ID, multi.batch)
	if err != nil || len(applied.ChildOutcomes) != 2 || applied.Checkpoint == request.PredecessorCheckpoint {
		t.Fatal("ordinary Apply did not commit the genuine original positive children", err)
	}
	for _, child := range applied.ChildOutcomes {
		if child.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("ordinary Apply did not return an actual committed source grant")
		}
	}
	before = captureDirectoryBatchDriftState(t, multi)
	if report, err := inspector.ObserveInventoryDrift(f.ctx, request); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
		t.Fatal("a superseded checkpoint disclosed positive inventory drift", err)
	}
	request.PredecessorCheckpoint = applied.Checkpoint
	aligned, err := inspector.ObserveInventoryDrift(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	assertReport(aligned, scimorganization.DirectoryMembershipDriftInSync, 2)
	assertDirectoryBatchDriftUnchanged(t, multi, before)
	if _, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete, Credential: x.bearer, ResourceID: x.groupID, IfMatch: nested.ETag,
		IdempotencyKey: "positive-inventory-delete-group"}); err != nil {
		t.Fatal("retain an explicit Group tombstone without withdrawing its grant", err)
	}
	before = captureDirectoryBatchDriftState(t, multi)
	retained, err := inspector.ObserveInventoryDrift(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	assertReport(retained, scimorganization.DirectoryMembershipDriftInSync, 1)
	if retained.Memberships[0].GroupID != multi.secondGroupID || !before.original.membership.Source {
		t.Fatal("a deleted Group was treated as positive or its omitted grant was implicitly retired")
	}
	assertDirectoryBatchDriftUnchanged(t, multi, before)
}

func TestNativeDirectoryGroupInventoryDriftConflictDispositionSkipsUnrelatedAttribution(t *testing.T) {
	for _, mode := range []string{"unproven User", "different actual local link"} {
		t.Run(mode, func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t)
			f := x.provider.f
			config := x.workerConfig(t)
			want := ssopg.DirectoryGroupInventoryUnprovenUser
			if mode == "different actual local link" {
				directoryGroupInventoryActiveUser(t, x)
				var err error
				config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
					TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
					Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}},
					Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: "unrelated-local"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				want = ssopg.DirectoryGroupInventoryMappingMismatch
			}
			generation := x.start(t)
			reads := 0
			trace := directoryBatchDriftProjectionTrace{read: func(context.Context, pgx.TraceQueryStartData) { reads++ }}
			config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
			inspector := directoryGroupInventoryTracedInspector(t, x, config, trace)
			before := captureDirectoryDriftState(t, x, generation.ID)
			report, err := inspector.ObserveInventoryDrift(f.ctx, directoryGroupInventoryRequest(generation))
			if err != nil || !report.Complete || len(report.Memberships) != 1 || reads != 0 {
				t.Fatal("unproven or mismatched source read a local attribution or disclosed a prefix", reads, err)
			}
			entry := report.Memberships[0]
			if entry.Disposition != want || entry.TeamID != "" || entry.User.UserID != identity.UserID(x.userID) ||
				entry.Drift != (scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}) {
				t.Fatal("an unsafe target was inferred from source IDs or independent local membership")
			}
			assertDirectoryDriftUnchanged(t, x, generation.ID, before)
		})
	}
}

func TestNativeDirectoryGroupInventoryDriftObservesDryRunAndRejectsStaleRequests(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	started, err := x.sync.Start(f.ctx, ssopg.DirectorySyncStartRequest{ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: x.providerVersion,
		MappingVersion: 1, Mode: ssopg.DirectorySyncDryRun, Key: directoryGenerationKey(t, "group-positive-inventory-dry-run")})
	if err != nil {
		t.Fatal(err)
	}
	config := x.workerConfig(t)
	config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
	inspector := directoryGroupInventoryInspector(t, x, f.pool, config)
	request := directoryGroupInventoryRequest(started.Generation)
	before := captureDirectoryDriftState(t, x, started.Generation.ID)
	if report, err := inspector.ObserveInventoryDrift(f.ctx, request); err != nil || !report.Complete || len(report.Memberships) != 1 ||
		report.Memberships[0].Drift.Kind != scimorganization.DirectoryMembershipDriftMissingSourceGrant {
		t.Fatal("an actual running dry-run generation could not inspect positive drift", err)
	}
	for _, edit := range []func(*ssopg.DirectoryGroupInventoryDriftRequest){
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.ProviderID = "other-provider" },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.MappingVersion++ },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.PredecessorCheckpoint[0] ^= 1 },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.MaximumEdges = 129 },
	} {
		invalid := request
		edit(&invalid)
		if report, err := inspector.ObserveInventoryDrift(f.ctx, invalid); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
			t.Fatal("stale scope/version/checkpoint or invalid bounds disclosed a report", err)
		}
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if report, err := inspector.ObserveInventoryDrift(canceled, request); err == nil || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
		t.Fatal("canceled positive inventory inspection disclosed a report", err)
	}
	assertDirectoryDriftUnchanged(t, x, started.Generation.ID, before)
}
