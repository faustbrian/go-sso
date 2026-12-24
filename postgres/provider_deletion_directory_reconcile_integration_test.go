//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionReconcilesHeldDirectoryChild(t *testing.T) {
	fixture := newDirectoryGroupApplyFixture(t)
	f := fixture.provider.f
	ctx := f.ctx
	installNativeProviderDeletionHistory(t, f, true)
	generation := fixture.start(t)
	batch := fixture.batch(t, generation, sso.DirectoryMembershipAdd)
	lossy, fault := providerLossService(t, f, fixture.provider.config, "SET state='reconciling',pending_batch")
	lossy, err := lossy.ForOrganization(string(fixture.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := lossy.DirectorySync(fixture.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := fixture.worker(t, bound).Apply(ctx, generation.ID, batch)
	if !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || uncertain.Checkpoint != ([32]byte{}) {
		t.Fatal("establish one committed child with an uncertain acknowledgement", err)
	}
	held, err := fixture.sync.Status(ctx, generation.ID)
	if err != nil || held.State != ssopg.DirectorySyncReconciling || held.Checkpoint != generation.Checkpoint || held.ReadCount != 0 {
		t.Fatal("the original batch must be held without advancing the cursor", err)
	}
	assertDirectoryCancelGrantAndChildEffects(t, fixture)

	deleted, err := nativeProviderDeletionService(t, fixture.provider.base, false).ProviderDelete(ctx, sso.ProviderDeleteRequest{
		ProviderID: fixture.scope.ProviderID, ExpectedVersion: generation.ProviderVersion,
	})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit provider deletion before settling its held batch", err)
	}
	worker := fixture.worker(t, fixture.sync)
	if result, err := worker.Apply(ctx, generation.ID, batch); !errors.Is(err, sso.ErrDirectoryReconciliation) || result.Checkpoint != ([32]byte{}) {
		t.Fatal("a deleted provider must not return a reconciling generation to running", err)
	}
	if status, err := fixture.sync.Status(ctx, generation.ID); err != nil || status != held {
		t.Fatal("settlement before cancellation changed the held generation", err)
	}
	drain := func(want bool) {
		t.Helper()
		assertSSODrain(t, f.pool, string(fixture.scope.TenantID), string(fixture.scope.OrganizationID), fixture.scope.ProviderID, string(deleted.Cascade.CascadeID), "directory-sync", want)
	}
	drain(true)
	canceling, err := fixture.sync.CancelExact(ctx, generation.ID, held.Version)
	if err != nil || canceling.Generation.State != ssopg.DirectorySyncCanceling || canceling.Generation.Checkpoint != generation.Checkpoint {
		t.Fatal("cancellation must retain the original outstanding batch", err)
	}
	other := fixture.batch(t, canceling.Generation, sso.DirectoryMembershipRemove)
	if result, err := worker.Apply(ctx, generation.ID, other); err == nil || len(result.ChildOutcomes) != 0 {
		t.Fatal("only the original held batch can be reconciled", err)
	}
	settled, err := worker.Apply(ctx, generation.ID, batch)
	member, memberErr := batch.Deltas[0].GroupMembership()
	if err != nil || memberErr != nil || len(settled.ChildOutcomes) != 1 || settled.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		settled.ChildOutcomes[0].Binding.CommandID != member.CommandID {
		t.Fatal("reconcile only the original committed child after provider deletion", err, memberErr)
	}
	checkpoint, err := settled.NextCheckpoint(batch)
	if err != nil || checkpoint == generation.Checkpoint {
		t.Fatal("the committed child must advance the checkpoint once", err)
	}
	final, err := fixture.sync.Status(ctx, generation.ID)
	if err != nil || final.State != ssopg.DirectorySyncCanceled || final.Version != canceling.Generation.Version+1 ||
		final.Checkpoint != checkpoint || final.ReadCount != 1 || final.AppliedCount != 1 || final.RejectedCount != 0 {
		t.Fatal("cancellation did not settle the original child and counts exactly once", err)
	}
	replay, err := fixture.sync.CancelExact(ctx, generation.ID, held.Version)
	if err != nil || replay.Completion.Binding != canceling.Completion.Binding || replay.Generation != final {
		t.Fatal("cancellation retry did not retain original command and current terminal generation", err)
	}
	if result, err := worker.Apply(ctx, generation.ID, fixture.batch(t, final, sso.DirectoryMembershipRemove)); err == nil || len(result.ChildOutcomes) != 0 {
		t.Fatal("settlement must not restore the provider's ability to grant", err)
	}
	assertDirectoryCancelGrantAndChildEffects(t, fixture)
	// Liveness: the held generation of a deleted provider settles to canceled,
	// so the sso deletion consumer's directory-sync code clears.
	drain(false)
	var pending, terminal int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`).Scan(&pending, &terminal); err != nil || pending != 9 || terminal != 0 {
		t.Fatal("directory settlement must not claim provider cleanup is complete", err)
	}
}

func TestNativeProviderDeletionStopsDirectoryAfterCommittedPrefix(t *testing.T) {
	multi := newDirectoryMultiEdgeFixture(t)
	fixture, batch, generation := multi.fixture, multi.batch, multi.generation
	f := fixture.provider.f
	installNativeProviderDeletionHistory(t, f, true)
	held, original := multi.holdFirstChild(t)
	deleted, err := nativeProviderDeletionService(t, fixture.provider.base, false).ProviderDelete(f.ctx, sso.ProviderDeleteRequest{
		ProviderID: fixture.scope.ProviderID, ExpectedVersion: generation.ProviderVersion,
	})
	if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("delete the provider with a committed original prefix", err)
	}
	if _, err := fixture.sync.CancelExact(f.ctx, held.ID, held.Version); err != nil && !errors.Is(err, sso.ErrDirectoryReconciliation) {
		t.Fatal("cancel the original directory generation", err)
	}
	for attempt := range 2 {
		prefix, err := multi.worker.Apply(f.ctx, generation.ID, batch)
		if !errors.Is(err, sso.ErrDirectoryReconciliation) || prefix.Checkpoint != ([32]byte{}) ||
			len(prefix.ChildOutcomes) != 1 || !reflect.DeepEqual(prefix.ChildOutcomes[0], original) {
			t.Fatal("stopping or replay disclosed anything but the original committed prefix", attempt, err)
		}
		want := held
		want.State, want.Version = ssopg.DirectorySyncCanceled, held.Version+2
		if status, err := fixture.sync.Status(f.ctx, held.ID); err != nil || status != want {
			t.Fatal("settling an incomplete prefix must cancel exactly once without advancing the cursor or counts", attempt, err)
		}
		multi.assertOnlyOriginalPrefixEffects(t, original)
	}
}
