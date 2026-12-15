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

type pagedDiscoveredGroupWithdrawalConsumer interface {
	ApplyPagedDiscoveredGroupWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

type pagedDiscoveredGroupTrace struct {
	read func(context.Context, pgx.TraceQueryStartData)
}

func (trace pagedDiscoveredGroupTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	trace.read(ctx, query)
	return ctx
}

func (pagedDiscoveredGroupTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func applyPagedDiscoveredGroupWithdrawal(t *testing.T, worker *ssopg.DirectoryMixedSyncService, ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	t.Helper()
	consumer, ok := any(worker).(pagedDiscoveredGroupWithdrawalConsumer)
	if !ok {
		t.Fatal("native mixed consumer cannot discover a bounded paged Group withdrawal")
	}
	return consumer.ApplyPagedDiscoveredGroupWithdrawal(ctx, provider, pageLimit, maximumPages)
}

func newPagedDiscoveredGroupWithdrawalJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDiscoveredGroupWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	// This separate real role effect must survive the ordinary withdrawal.
	request := j.request
	request.PredecessorCheckpoint = j.generation.Checkpoint
	request.Deltas = request.Deltas[3:]
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ApplyGeneration(f.ctx, request)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish independent native role contribution", err)
	}
	j.generation, err = x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Only inert legacy history is synthetic. The selected target, SCIM link,
	// exact edge and member-source attribution all came from native owner Work.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,provider_id,connection_id,'!legacy-page-'||lpad(n::text,3,'0'),team_id,user_id,version,organization_member_version,true
 FROM organization.directory_team_grants CROSS JOIN generate_series(1,128) n WHERE group_id=$1`, j.groups[0]); err != nil {
		t.Fatal("retain preceding legacy parents without withdrawal authority", err)
	}
	return j
}

func pagedDiscoveredGroupTracePool(t *testing.T, j directoryMixedJourney, read func(context.Context, pgx.TraceQueryStartData)) *database.Pool {
	t.Helper()
	f := j.fixture.provider.f
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = f.database
		config.ConnConfig.Tracer = pagedDiscoveredGroupTrace{read: read}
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

func isPagedDiscoveredGroupInventoryRead(query pgx.TraceQueryStartData) bool {
	return len(query.Args) == 10 && strings.Contains(query.SQL, "LEFT JOIN page p ON true") && strings.Contains(query.SQL, "directory_team_member_sources")
}

func TestNativeDirectoryMixedPagedGroupWithdrawalFindsBeyond128AndRecoversOriginal(t *testing.T) {
	j := newPagedDiscoveredGroupWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	worker := discoveredGroupWithdrawalWorker(t, j, f.pool)
	before := retainedMemberInventorySnapshot(t, x)
	for _, budget := range [][2]uint16{{128, 1}, {1, 128}} {
		got, err := applyPagedDiscoveredGroupWithdrawal(t, worker, f.ctx, j.generation.Provider, budget[0], budget[1])
		if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
			t.Fatal("preceding pages without a candidate changed retained state", budget, err)
		}
	}
	if got, err := applyPagedDiscoveredGroupWithdrawal(t, worker, f.ctx, j.generation.Provider, 128, 2); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("inventory omission replaced actual absent-edge authority", err)
	}
	withdrawDiscoveredGroupMember(t, j)
	before = retainedMemberInventorySnapshot(t, x)
	if got, err := worker.ApplyDiscoveredGroupWithdrawal(f.ctx, j.generation.Provider, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
		t.Fatal("incumbent whole API admitted an overflow prefix", err)
	}
	preserved := discoveredGroupWithdrawalPreservedState(t, j)
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	got, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) {
		t.Fatal("paged candidate was not sealed as the original before Work", err)
	}
	original := retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j})
	loss, childFault := providerLossPool(t, f, "UPDATE organization.directory_team_grants")
	uncertain, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, loss), f.ctx, j.generation.Provider, 1, 1)
	if !childFault.seen.Load() || !childFault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 || uncertain.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown || uncertain.Checkpoint != ([32]byte{}) || retainedDiscoveredWithdrawalDigest(t, discoveredWithdrawalJourney{directoryMixedJourney: j}) != original {
		t.Fatal("pending original was reselected or advanced on lost acknowledgment", err)
	}
	pageReads := 0
	recoveryPool := pagedDiscoveredGroupTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
		if isPagedDiscoveredGroupInventoryRead(query) {
			pageReads++
		}
	})
	result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, recoveryPool), f.ctx, j.generation.Provider, 1, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.ChildOutcomes[0].Binding != uncertain.ChildOutcomes[0].Binding || result.Checkpoint == ([32]byte{}) || pageReads != 0 {
		t.Fatal("fresh owner did not recover exact original before inventory reads", err, pageReads)
	}
	if discoveredGroupWithdrawalPreservedState(t, j) != preserved {
		t.Fatal("paged ordinary withdrawal changed sibling sources, local teams, roles, membership or Users")
	}
	var active bool
	var version, effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::int,
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1')
 FROM organization.directory_team_grants WHERE group_id=$1`, j.groups[0]).Scan(&active, &version, &effects); err != nil || active || version != 2 || effects != 3 {
		t.Fatal("paged withdrawal omitted or duplicated its exact effect", err)
	}
}

func TestNativeDirectoryMixedPagedGroupWithdrawalRejectsChangedCandidatePageAndState(t *testing.T) {
	for _, change := range []string{"candidate-page", "candidate-user"} {
		t.Run(change, func(t *testing.T) {
			j := newPagedDiscoveredGroupWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			withdrawDiscoveredGroupMember(t, j)
			reads, changed, after := 0, false, ""
			pool := pagedDiscoveredGroupTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
				if !isPagedDiscoveredGroupInventoryRead(query) {
					return
				}
				reads++
				if reads != 3 {
					return
				}
				if change == "candidate-page" {
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET version=version+1 WHERE group_id=$1`, j.groups[0]); err != nil {
						t.Fatal(err)
					}
				} else {
					setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[1], j.revisions[1], false)
				}
				changed, after = true, retainedMemberInventorySnapshot(t, x)
			})
			result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
			if !changed || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != after {
				t.Fatal("changed candidate page or SCIM state authorized an effect", err, reads)
			}
		})
	}
}

func TestNativeDirectoryMixedPagedGroupWithdrawalKeepsActiveUserThroughLockedWorkAndOriginalResume(t *testing.T) {
	for _, entrypoint := range []string{"paged-discovery", "public-original-resume"} {
		t.Run(entrypoint, func(t *testing.T) {
			j := newPagedDiscoveredGroupWithdrawalJourney(t)
			f := j.fixture.provider.f
			withdrawDiscoveredGroupMember(t, j)
			if entrypoint == "public-original-resume" {
				pool, fault := providerLossPool(t, f, "pending_original=$11")
				result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
				if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
					t.Fatal("retain the original active-only paged candidate before Work", err)
				}
			}
			preserved := discoveredGroupWithdrawalPreservedState(t, j)
			var original string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(to_jsonb(g),to_jsonb(s))::text
 FROM organization.directory_team_grants g JOIN organization.directory_team_member_sources s
 USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) WHERE group_id=$1`, j.groups[0]).Scan(&original); err != nil {
				t.Fatal(err)
			}
			localReads, changed := 0, false
			pool := pagedDiscoveredGroupTracePool(t, j, func(_ context.Context, query pgx.TraceQueryStartData) {
				if len(query.Args) != 7 || query.Args[4] != j.groups[0] || !strings.HasPrefix(query.SQL, "SELECT\n EXISTS(SELECT 1 FROM organization.team_memberships local ") {
					return
				}
				localReads++
				// Fresh discovery observes the target twice before adoption. The
				// next ordinary input read is after beforeNew's active User check,
				// but before Work locks the SCIM connection. A retained original
				// skips discovery and reaches that same boundary on its first read.
				if changed || entrypoint == "paged-discovery" && localReads != 3 {
					return
				}
				changed = true
				setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.users[1], j.revisions[1], false)
			})
			worker := discoveredGroupWithdrawalWorker(t, j, pool)
			if entrypoint == "public-original-resume" {
				// No explicit provenance selector survives on this fresh public
				// owner. The sealed profile must restore its mandatory selection.
				p := j.fixture.provider
				var err error
				worker, err = ssopg.NewRetainedDirectoryMixedSyncService(pool, j.scope, j.config, p.config.Envelope, p.config.KeyReference)
				if err != nil {
					t.Fatal(err)
				}
			}
			var result sso.DirectoryApplyResult
			var err error
			if entrypoint == "paged-discovery" {
				result, err = applyPagedDiscoveredGroupWithdrawal(t, worker, f.ctx, j.generation.Provider, 128, 2)
			} else {
				result, err = worker.ResumeGeneration(f.ctx, j.generation.ID)
			}
			if !changed || err == nil || result.Checkpoint != ([32]byte{}) {
				t.Fatal("active User lost before locked Work authorized a withdrawal", err, localReads)
			}
			for _, child := range result.ChildOutcomes {
				if child.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("inactive User committed an active-only discovered withdrawal")
				}
			}
			var current string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(to_jsonb(g),to_jsonb(s))::text
 FROM organization.directory_team_grants g JOIN organization.directory_team_member_sources s
 USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) WHERE group_id=$1`, j.groups[0]).Scan(&current); err != nil || current != original || discoveredGroupWithdrawalPreservedState(t, j) != preserved {
				t.Fatal("inactive User withdrawal changed target provenance or independent retained state", err)
			}
		})
	}
}

func TestNativeDirectoryMixedPagedGroupWithdrawalPublicResumeRetainsFirstAdmissionDeadline(t *testing.T) {
	j := newPagedDiscoveredGroupWithdrawalJourney(t)
	f := j.fixture.provider.f
	withdrawDiscoveredGroupMember(t, j)
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	if result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("retain the tagged ordinary original before Work", err)
	}
	original := j.config.ApplyAuthorization
	var firstDeadline time.Time
	mixedCalls, nestedBounded := 0, false
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		evidence, err := original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
		if d.Request.Action != "identity.sso.directory-sync-apply-mixed" {
			return evidence, err
		}
		mixedCalls++
		if mixedCalls == 1 {
			firstDeadline = d.Request.Environment.Time.Add(time.Second)
			evidence.ValidUntil = firstDeadline
		} else {
			deadline, bounded := ctx.Deadline()
			nestedBounded = bounded && !deadline.After(firstDeadline)
		}
		return evidence, err
	})
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ResumeGeneration(f.ctx, j.generation.ID)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || mixedCalls < 2 || !nestedBounded {
		t.Fatal("nested ordinary Apply renewed public Resume's first admission lifetime", mixedCalls, nestedBounded, err)
	}
}

func TestNativeDirectoryMixedPagedGroupWithdrawalPublicResumeRequiresInventoryPermission(t *testing.T) {
	j := newPagedDiscoveredGroupWithdrawalJourney(t)
	f := j.fixture.provider.f
	withdrawDiscoveredGroupMember(t, j)
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	if result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("retain the tagged ordinary original before Work", err)
	}
	original := j.config.ApplyAuthorization
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		if d.Request.Action == retainedMemberInspectionAction {
			return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
		}
		return original.ObserveDirectoryGroupAuthorization(ctx, d, epoch)
	})
	before := retainedMemberInventorySnapshot(t, j.fixture)
	result, err := discoveredGroupWithdrawalWorker(t, j, f.pool).ResumeGeneration(f.ctx, j.generation.ID)
	if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, j.fixture) != before {
		t.Fatal("public original resume bypassed current retained-member inspection permission", err)
	}
}

func TestNativeDirectoryMixedPagedGroupWithdrawalRequiresBothCurrentPermissionsAndEarliestDeadline(t *testing.T) {
	for _, action := range []authorization.Action{"identity.sso.directory-sync-apply-mixed", retainedMemberInspectionAction} {
		t.Run(string(action), func(t *testing.T) {
			j := newPagedDiscoveredGroupWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			withdrawDiscoveredGroupMember(t, j)
			before := retainedMemberInventorySnapshot(t, x)
			original := j.config.ApplyAuthorization
			calls := 0
			j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, decision authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if decision.Request.Action == action {
					calls++
					if calls > 1 {
						return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
					}
				}
				return original.ObserveDirectoryGroupAuthorization(ctx, decision, epoch)
			})
			got, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, f.pool), f.ctx, j.generation.Provider, 128, 2)
			if calls < 2 || !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(got, sso.DirectoryApplyResult{}) || retainedMemberInventorySnapshot(t, x) != before {
				t.Fatal("stale admission bypassed a current permission", calls, err)
			}
		})
	}
	j := newPagedDiscoveredGroupWithdrawalJourney(t)
	f := j.fixture.provider.f
	withdrawDiscoveredGroupMember(t, j)
	original := j.config.ApplyAuthorization
	var firstDeadline time.Time
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, decision authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		evidence, err := original.ObserveDirectoryGroupAuthorization(ctx, decision, epoch)
		if decision.Request.Action == retainedMemberInspectionAction {
			if firstDeadline.IsZero() {
				firstDeadline = decision.Request.Environment.Time.Add(2 * time.Second)
			}
			evidence.ValidUntil = firstDeadline
		}
		return evidence, err
	})
	reads, bounded := 0, true
	pool := pagedDiscoveredGroupTracePool(t, j, func(ctx context.Context, query pgx.TraceQueryStartData) {
		if isPagedDiscoveredGroupInventoryRead(query) {
			reads++
			deadline, ok := ctx.Deadline()
			bounded = bounded && ok && !deadline.After(firstDeadline)
		}
	})
	result, err := applyPagedDiscoveredGroupWithdrawal(t, discoveredGroupWithdrawalWorker(t, j, pool), f.ctx, j.generation.Provider, 128, 2)
	if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || reads != 3 || !bounded {
		t.Fatal("paged selection or recheck renewed the earliest original authorization", err, reads, bounded)
	}
}
