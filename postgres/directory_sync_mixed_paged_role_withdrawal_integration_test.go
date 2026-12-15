//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type pagedDiscoveredRoleWithdrawalConsumer interface {
	ApplyPagedDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

func applyPagedDiscoveredRoleWithdrawal(t *testing.T, worker *ssopg.DirectoryMixedSyncService, ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	t.Helper()
	consumer, ok := any(worker).(pagedDiscoveredRoleWithdrawalConsumer)
	if !ok {
		t.Fatal("native mixed consumer cannot discover a bounded paged role withdrawal")
	}
	return consumer.ApplyPagedDiscoveredRoleWithdrawal(ctx, provider, pageLimit, maximumPages)
}

func newPagedDiscoveredRoleWithdrawalJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDiscoveredRoleWithdrawalJourney(t)
	f := j.fixture.provider.f
	// Only inert historical parents are synthetic. The eligible role, unique
	// canonical User link and exact contribution come from native owner Work.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,provider_id,connection_id,'!legacy-role-page-'||lpad(n::text,3,'0'),team_id,user_id,version,organization_member_version,true
 FROM organization.directory_team_grants CROSS JOIN generate_series(1,128) n WHERE group_id=$1`, j.groups[1]); err != nil {
		t.Fatal("retain preceding legacy parents without withdrawal authority", err)
	}
	return j
}

type pagedDiscoveredRoleTrace struct {
	read func(context.Context, pgx.TraceQueryStartData)
}

func (trace pagedDiscoveredRoleTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	trace.read(ctx, query)
	return ctx
}

func (pagedDiscoveredRoleTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func pagedDiscoveredRoleTracePool(t *testing.T, j directoryMixedJourney, read func(context.Context, pgx.TraceQueryStartData)) *database.Pool {
	t.Helper()
	f := j.fixture.provider.f
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = f.database
		config.ConnConfig.Tracer = pagedDiscoveredRoleTrace{read: read}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return pool
}

func isPagedDiscoveredRoleInventoryRead(query pgx.TraceQueryStartData) bool {
	return len(query.Args) == 10 && strings.Contains(query.SQL, "LEFT JOIN page p ON true") && strings.Contains(query.SQL, "directory_team_role_grants")
}

type pagedDiscoveredRoleTargetObservation struct {
	parent, role                           string
	allEffects, roleEffects, sourceEffects int
}

func pagedDiscoveredRoleTargetState(t *testing.T, j directoryMixedJourney) pagedDiscoveredRoleTargetObservation {
	t.Helper()
	f := j.fixture.provider.f
	var target pagedDiscoveredRoleTargetObservation
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(g)::text,to_jsonb(r)::text,
 (SELECT count(*) FROM outbox_messages),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='identity.scim.user_patched.v1')
 FROM organization.directory_team_grants g JOIN organization.directory_team_role_grants r USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE g.group_id=$1`, j.groups[1]).Scan(&target.parent, &target.role, &target.allEffects, &target.roleEffects, &target.sourceEffects); err != nil {
		t.Fatal(err)
	}
	return target
}

func TestNativeDirectoryMixedPagedRoleWithdrawalFindsBeyond128AndRecoversOriginal(t *testing.T) {
	j := newPagedDiscoveredRoleWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	worker := discoveredGroupWithdrawalWorker(t, j, f.pool)
	before := retainedMemberInventorySnapshot(t, x)
	for _, budget := range [][2]uint16{{128, 1}, {1, 128}, {128, 2}} {
		result, err := applyPagedDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, budget[0], budget[1])
		if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
			t.Fatal("bounded scan without an eligible role changed retained state", budget, err)
		}
	}
	setDiscoveredRoleEdge(t, j, false)
	before = retainedMemberInventorySnapshot(t, x)
	if result, err := applyDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("incumbent whole API admitted an overflow prefix", err)
	}
	for _, budget := range [][2]uint16{{128, 1}, {1, 128}} {
		result, err := applyPagedDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, budget[0], budget[1])
		if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
			t.Fatal("candidate beyond the traversal budget authorized a role effect", budget, err)
		}
	}
	preserved := discoveredRoleWithdrawalPreservedState(t, j)
	var eventsBefore int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'`).Scan(&eventsBefore); err != nil {
		t.Fatal(err)
	}
	pool, adoption := providerLossPool(t, f, "pending_original=$11")
	result, err := applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
	if !adoption.seen.Load() || !adoption.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("later-page role was not sealed before child Work", err)
	}
	original := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
	loss, child := providerLossPool(t, f, "DELETE FROM organization.directory_team_role_grants")
	uncertain, err := applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, loss), f.ctx, j.generation.Provider, 1, 1)
	if !child.seen.Load() || !child.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown || uncertain.Checkpoint != ([32]byte{}) || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != original {
		t.Fatal("smaller traversal budget replaced or advanced an uncertain role original", err)
	}
	pageReads := 0
	recoveryPool := pagedDiscoveredRoleTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
		if isPagedDiscoveredRoleInventoryRead(query) {
			pageReads++
		}
	})
	result, err = applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, recoveryPool), f.ctx, j.generation.Provider, 1, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding || result.Checkpoint == ([32]byte{}) || pageReads != 0 {
		t.Fatal("fresh owner did not recover exact role original before page reads", err, pageReads)
	}
	if discoveredRoleWithdrawalPreservedState(t, j) != preserved {
		t.Fatal("paged role withdrawal changed sibling roles, ordinary contributions, local grants or Users")
	}
	var active, empty bool
	var roles, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT active FROM organization.directory_team_grants WHERE group_id=$1),
 (SELECT count(*) FROM organization.directory_team_role_grants WHERE group_id=$1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1'),
 pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$2`, j.groups[1], string(j.generation.ID)).Scan(&active, &roles, &events, &empty); err != nil || active || roles != 0 || events != eventsBefore+1 || !empty {
		t.Fatal("exact role withdrawal omitted or duplicated its native effect or custody settlement", err)
	}
}

func TestNativeDirectoryMixedPagedRoleWithdrawalRejectsChangedCandidatePageAndState(t *testing.T) {
	for _, change := range []string{"candidate-page", "candidate-user"} {
		t.Run(change, func(t *testing.T) {
			j := newPagedDiscoveredRoleWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			setDiscoveredRoleEdge(t, j, false)
			reads, changed, after := 0, false, ""
			pool := pagedDiscoveredRoleTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
				if !isPagedDiscoveredRoleInventoryRead(query) {
					return
				}
				reads++
				if reads != 3 {
					return
				}
				if change == "candidate-page" {
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET version=version+1 WHERE group_id=$1`, j.groups[1]); err != nil {
						t.Fatal(err)
					}
				} else {
					setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[0], j.revisions[0], false)
				}
				changed, after = true, retainedMemberInventorySnapshot(t, x)
			})
			result, err := applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
			if !changed || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != after {
				t.Fatal("changed candidate page or canonical User authorized a role effect", err, reads)
			}
		})
	}
}

func TestNativeDirectoryMixedPagedRoleWithdrawalRequiresInventoryPermissionAndDeadline(t *testing.T) {
	for _, variant := range []string{"inspection-denied", "inspection-expired"} {
		t.Run(variant, func(t *testing.T) {
			j := newPagedDiscoveredRoleWithdrawalJourney(t)
			f := j.fixture.provider.f
			setDiscoveredRoleEdge(t, j, false)
			original := j.config.ApplyAuthorization
			j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if d.Request.Action == discoveredRoleInventoryAction && variant == "inspection-denied" {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				}
				evidence, err := original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
				if d.Request.Action == discoveredRoleInventoryAction {
					evidence.ValidUntil = d.Request.Environment.Time
				}
				return evidence, err
			})
			before := retainedMemberInventorySnapshot(t, j.fixture)
			result, err := applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 128, 2)
			if err == nil || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, j.fixture) != before {
				t.Fatal("paged discovery bypassed role inspection authorization or its original deadline", err)
			}
		})
	}
}

func TestNativeDirectoryMixedPagedRoleWithdrawalRetainsActiveUserFenceThroughOriginalResume(t *testing.T) {
	for _, entrypoint := range []string{"paged-discovery", "public-original-resume"} {
		t.Run(entrypoint, func(t *testing.T) {
			j := newPagedDiscoveredRoleWithdrawalJourney(t)
			f := j.fixture.provider.f
			setDiscoveredRoleEdge(t, j, false)
			if entrypoint == "public-original-resume" {
				pool, fault := providerLossPool(t, f, "pending_original=$11")
				result, err := applyPagedDiscoveredRoleWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
				if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
					t.Fatal("retain exact paged role original before Work", err)
				}
			}
			targetBefore := pagedDiscoveredRoleTargetState(t, j)
			preserved := discoveredRoleWithdrawalPreservedState(t, j)
			changed := false
			pool := pagedDiscoveredRoleTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
				// Role Work's input read follows the preliminary SCIM User recheck.
				// Discovery's role-attribution reads have eight, not seven, keys.
				if changed || len(query.Args) != 7 || query.Args[4] != j.groups[1] {
					return
				}
				changed = true
				setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[0], j.revisions[0], false)
			})
			worker := discoveredGroupWithdrawalWorker(t, j, pool)
			var result sso.DirectoryApplyResult
			var err error
			if entrypoint == "public-original-resume" {
				result, err = worker.ResumeGeneration(f.ctx, j.generation.ID)
			} else {
				result, err = applyPagedDiscoveredRoleWithdrawal(t, worker, f.ctx, j.generation.Provider, 128, 2)
			}
			if !changed || err == nil {
				t.Fatal("late inactive User authorized the adopted paged role effect", err)
			}
			for _, child := range result.ChildOutcomes {
				if child.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("late inactive User committed a role effect")
				}
			}
			// The intentional native User PATCH emits one source lifecycle event.
			// Failed role Work must emit none and preserve all grant projections.
			current := pagedDiscoveredRoleTargetState(t, j)
			preservedUnchanged := discoveredRoleWithdrawalPreservedState(t, j) == preserved
			if current.parent != targetBefore.parent || current.role != targetBefore.role || !preservedUnchanged ||
				current.roleEffects != targetBefore.roleEffects || current.sourceEffects != targetBefore.sourceEffects+1 || current.allEffects != targetBefore.allEffects+1 {
				t.Fatalf("failed active-User Work: parent unchanged=%t, role unchanged=%t, preserved unchanged=%t, role events %d->%d, all events %d->%d, source patch events %d->%d",
					current.parent == targetBefore.parent, current.role == targetBefore.role, preservedUnchanged,
					targetBefore.roleEffects, current.roleEffects, targetBefore.allEffects, current.allEffects,
					targetBefore.sourceEffects, current.sourceEffects)
			}
		})
	}
}
