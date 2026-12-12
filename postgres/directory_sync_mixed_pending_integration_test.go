//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectoryMixedResumesPendingByKnownProvider(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "resume-original-suffix"
		if canceled {
			name = "reconcile-canceled-prefix"
		}
		t.Run(name, func(t *testing.T) {
			j := newRetainedPendingMixedJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			held, err := x.sync.Status(f.ctx, j.generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			if canceled {
				if _, err := x.sync.CancelExact(f.ctx, held.ID, held.Version); err != nil {
					t.Fatal("cancel the retained original", err)
				}
			}
			fresh := retainedPendingMixedWorker(t, j, j.scope, j.config)
			result, err := fresh.ResumePendingGeneration(f.ctx, j.generation.Provider)
			wantChildren := 2
			if canceled {
				wantChildren = 1
				if !errors.Is(err, sso.ErrDirectoryReconciliation) || result.Checkpoint != ([32]byte{}) {
					t.Fatal("pending recovery revived a canceled suffix", err)
				}
			} else if err != nil || result.Checkpoint == ([32]byte{}) {
				t.Fatal("known provider did not resume the retained original", err)
			}
			if len(result.ChildOutcomes) != wantChildren {
				t.Fatal("pending recovery changed the original child count", len(result.ChildOutcomes))
			}
			for i, child := range result.ChildOutcomes {
				if child.Binding.CommandID != j.childIDs[i] || child.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("pending recovery lost the original ordered receipt", i)
				}
			}
			assertRetainedMixedOriginalEffects(t, j, wantChildren)
			settled, err := x.sync.Status(f.ctx, j.generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			if canceled {
				if settled.State != ssopg.DirectorySyncCanceled || settled.Checkpoint != j.generation.Checkpoint || settled.ReadCount != 0 || settled.AppliedCount != 0 {
					t.Fatal("canceled recovery advanced or counted the incomplete original")
				}
			} else if settled.Version != j.generation.Version+2 || settled.Checkpoint != result.Checkpoint || settled.ReadCount != 2 || settled.AppliedCount != 2 {
				t.Fatal("pending recovery did not settle the original exactly once")
			}
			assertPendingMixedDenied(t, fresh, f.ctx, j.generation.Provider, sso.ErrForbidden)
			if after, err := x.sync.Status(f.ctx, j.generation.ID); err != nil || after != settled {
				t.Fatal("a second pending recovery changed the settled original", err)
			}
			assertRetainedMixedOriginalEffects(t, j, wantChildren)
			if !canceled {
				replay, err := j.worker(t, f.pool).ApplyGeneration(f.ctx, j.request)
				if err != nil || !reflect.DeepEqual(replay, result) {
					t.Fatal("known-provider recovery changed explicit original replay", err)
				}
			}
		})
	}
}

func TestNativeDirectoryMixedPendingRecoveryRequiresExactScopeAndCurrentAuthority(t *testing.T) {
	j := newRetainedPendingMixedJourney(t)
	f := j.fixture.provider.f
	before := captureDirectoryMixedDriftState(t, j)
	for _, axis := range []string{"tenant", "organization", "provider", "connection"} {
		t.Run(axis, func(t *testing.T) {
			scope, provider := j.scope, j.generation.Provider
			switch axis {
			case "tenant":
				scope.TenantID += "-foreign"
			case "organization":
				scope.OrganizationID += "-foreign"
			case "provider":
				provider += "-foreign"
			case "connection":
				scope.ConnectionID += "-foreign"
			}
			worker := retainedPendingMixedWorker(t, j, scope, j.config)
			assertPendingMixedDenied(t, worker, f.ctx, provider, sso.ErrForbidden)
			assertDirectoryMixedDriftUnchanged(t, j, before)
		})
	}
	deniedConfig := j.config
	deniedConfig.ApplyAuthorization = directoryGroupPolicy(func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
	})
	denied := retainedPendingMixedWorker(t, j, j.scope, deniedConfig)
	assertPendingMixedDenied(t, denied, f.ctx, j.generation.Provider, sso.ErrForbidden)
	assertDirectoryMixedDriftUnchanged(t, j, before)
	assertPendingMixedDenied(t, j.worker(t, f.pool), f.ctx, j.generation.Provider, sso.ErrInvalidInput)
	for _, provider := range []sso.ProviderID{"", "invalid provider", sso.ProviderID(strings.Repeat("p", 129))} {
		assertPendingMixedDenied(t, denied, f.ctx, provider, sso.ErrInvalidInput)
	}
	assertPendingMixedDenied(t, denied, nil, j.generation.Provider, sso.ErrInvalidInput)
	var absent *ssopg.DirectoryMixedSyncService
	assertPendingMixedDenied(t, absent, f.ctx, j.generation.Provider, sso.ErrInvalidInput)
	assertDirectoryMixedDriftUnchanged(t, j, before)
	assertRetainedMixedOriginalEffects(t, j, 1)
	revokeDirectorySelectedStartSource(t, j.fixture)
	current := retainedPendingMixedWorker(t, j, j.scope, j.config)
	assertPendingMixedDenied(t, current, f.ctx, j.generation.Provider, sso.ErrForbidden)
	assertDirectoryMixedDriftUnchanged(t, j, before)
}

func newRetainedPendingMixedJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	j := newDirectoryMixedJourney(t)
	installRetainedMixedCustody(t, j)
	x, f := j.fixture, j.fixture.provider.f
	j.request.Deltas = j.request.Deltas[:2]
	configured := retainedPendingMixedWorker(t, j, j.scope, j.config)
	assertPendingMixedDenied(t, configured, f.ctx, j.generation.Provider, sso.ErrForbidden)
	loss, fault := providerLossService(t, f, x.provider.config, "INSERT INTO organization.directory_membership_grants")
	loss, err := loss.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := loss.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := admin.WithRetainedMixedChildren(j.config)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := worker.ApplyGeneration(f.ctx, j.request)
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Checkpoint != ([32]byte{}) {
		t.Fatal("prepare a real lost-increment retained original", err)
	}
	assertRetainedMixedOriginalEffects(t, j, 1)
	return j
}

func retainedPendingMixedWorker(t *testing.T, j directoryMixedJourney, scope ssopg.DirectoryGroupSyncConfig, config ssopg.DirectorySyncMixedConfig) *ssopg.DirectoryMixedSyncService {
	t.Helper()
	p := j.fixture.provider
	worker, err := ssopg.NewRetainedDirectoryMixedSyncService(p.f.pool, scope, config, p.config.Envelope, p.config.KeyReference)
	if err != nil {
		t.Fatal("construct the native retained mixed owner", err)
	}
	return worker
}

func assertPendingMixedDenied(t *testing.T, worker *ssopg.DirectoryMixedSyncService, ctx context.Context, provider sso.ProviderID, want error) {
	t.Helper()
	result, err := worker.ResumePendingGeneration(ctx, provider)
	if !errors.Is(err, want) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("pending recovery disclosed work or did not fail closed", err)
	}
}
