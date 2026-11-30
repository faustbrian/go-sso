//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func pendingDirectoryDeletion(t *testing.T, x managedDirectoryDeletionFixture) scimpostgres.ConnectionDeletionBulkScope {
	t.Helper()
	f := x.provider.f
	deleted, err := x.managed.ConnectionDelete(f.ctx, scimpostgres.ConnectionDeleteRequest{Authentication: x.admin,
		Selector: scim.ConnectionDeleteRequest{ConnectionID: x.created.Connection.Scope().ProviderConnectionID, ExpectedVersion: x.created.Connection.Version()}})
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied || deleted.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the actual managed connection deletion", err)
	}
	out := scimpostgres.ConnectionDeletionBulkScope{Connection: x.created.Connection.Scope(), CascadeID: deleted.Deletion.Cascade.CascadeID,
		Generation: deleted.Deletion.Cascade.Generation}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT aggregate_version,trigger_event_id FROM scim.connection_delete_cascades
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND cascade_id=$5 AND state='pending'`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID, string(out.CascadeID)).
		Scan(&out.AggregateVersion, &out.TriggerEventID); err != nil {
		t.Fatal("retain the exact native deletion admission", err)
	}
	return out
}

func TestNativeObserveSCIMDeletionDirectoryWork(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	generation := x.start(t)
	batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
	lossPool, fault := providerLossPool(t, f, "SET state='reconciling',pending_batch")
	provider, err := ssopg.NewProviderService(lossPool, x.provider.config, x.admin, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	provider, err = provider.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lossSync, err := provider.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.worker(t, lossSync).Apply(f.ctx, generation.ID, batch); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) {
		t.Fatal("retain a genuine original Group after lost acknowledgment", err)
	}
	deletion := pendingDirectoryDeletion(t, x)
	before := managedDirectoryDeletionEffects(t, f)
	history := directoryDeletionObservationHistory(t, f)
	want := ssopg.DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: generation.ID, State: ssopg.DirectorySyncReconciling, BatchHeld: true}
	var samples [3]time.Duration
	for i := range samples {
		start := time.Now()
		observed, err := x.sync.ObserveSCIMDeletionDirectoryWork(f.ctx, deletion)
		samples[i] = time.Since(start)
		if err != nil || observed != want {
			t.Fatal("observe only the exact held generation without its child or commitment", err)
		}
	}
	t.Logf("complete authorized status call: held-job samples=%v; includes both SSO and SCIM admission checks; warm, isolated local fixture", samples)
	if after := managedDirectoryDeletionEffects(t, f); after != before {
		t.Fatal("observation changed original effects or settlement history")
	}
	if directoryDeletionObservationHistory(t, f) != history {
		t.Fatal("observation created command, request-key, audit or outbox history")
	}
	t.Run("read does not lock pending work", func(t *testing.T) {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		for _, statement := range []string{
			`SELECT true FROM sso_providers.directory_sync_generations WHERE connection_id=$1 FOR UPDATE`,
			`SELECT true FROM scim.connections WHERE connection_id=$1 FOR UPDATE`,
			`SELECT true FROM scim.connection_delete_cascades WHERE connection_id=$1 FOR UPDATE`,
		} {
			var found bool
			if err := tx.QueryRow(f.ctx, statement, x.scope.ConnectionID).Scan(&found); err != nil || !found {
				t.Fatal("hold the exact pending native work's row locks", err)
			}
		}
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		if observed, err := x.sync.ObserveSCIMDeletionDirectoryWork(ctx, deletion); err != nil || observed != want {
			t.Fatal("detached observation waited for writer row locks", err)
		}
	})
	held, err := x.sync.Status(f.ctx, generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	settled, err := x.sync.ReconcileSCIMDeletionGroup(f.ctx, x.workerConfig(t).Mapping, ssopg.DirectorySyncSCIMDeletionGroupRequest{
		Deletion: deletion, GenerationID: generation.ID, ExpectedVersion: held.Version, Batch: batch,
		Key: directoryGenerationKey(t, "observe-managed-directory-settlement")})
	if err != nil || settled.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("settle the genuine committed original through its native owner", err)
	}
	before = managedDirectoryDeletionEffects(t, f)
	history = directoryDeletionObservationHistory(t, f)
	if observed, err := x.sync.ObserveSCIMDeletionDirectoryWork(f.ctx, deletion); err != nil || observed != (ssopg.DirectorySyncSCIMDeletionDirectoryWork{}) {
		t.Fatal("settled history is not open directory work", err)
	}
	if managedDirectoryDeletionEffects(t, f) != before || directoryDeletionObservationHistory(t, f) != history {
		t.Fatal("absence observation acknowledged or changed the pending deletion")
	}
}

func directoryDeletionObservationHistory(t *testing.T, f *orgFixture) [4]int {
	t.Helper()
	var out [4]int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM audit.records),(SELECT count(*) FROM outbox_messages)`).Scan(&out[0], &out[1], &out[2], &out[3]); err != nil {
		t.Fatal("observe native command, request-key, audit and outbox history", err)
	}
	return out
}

func TestNativeObserveSCIMDeletionDirectoryWorkIncludesEveryOpenState(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	generation := x.start(t)
	deletion := pendingDirectoryDeletion(t, x)
	commitment, err := x.batch(t, generation, sso.DirectoryMembershipAdd).Commitment()
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		state ssopg.DirectorySyncState
		held  bool
	}{{ssopg.DirectorySyncRunning, false}, {ssopg.DirectorySyncRunning, true}, {ssopg.DirectorySyncReconciling, true}, {ssopg.DirectorySyncCanceling, true}} {
		t.Run(string(variant.state)+map[bool]string{false: "-idle", true: "-held"}[variant.held], func(t *testing.T) {
			var pending []byte
			if variant.held {
				pending = commitment[:]
			}
			// Select valid crash/recovery predecessor variants on the native generation.
			if tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state=$2,pending_batch=$3,mapping_version=9,generation=7 WHERE generation_id=$1`, string(generation.ID), string(variant.state), pending); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("select the native generation predecessor variant", err)
			}
			want := ssopg.DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: generation.ID, State: variant.state, BatchHeld: variant.held}
			if observed, err := x.sync.ObserveSCIMDeletionDirectoryWork(f.ctx, deletion); err != nil || observed != want {
				t.Fatal("open work was missed because of state, hold, generation or mapping version", err)
			}
		})
	}
}

type directoryDeletionObservationPolicy struct {
	calls int
	check func(int)
	deny  int
}

func (p *directoryDeletionObservationPolicy) ObserveDirectorySyncAuthorization(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	p.calls++
	if p.check != nil {
		p.check(p.calls)
	}
	return (managedDirectoryAdminPolicy{deny: p.calls == p.deny}).ObserveDirectorySyncAuthorization(ctx, d, epoch)
}

func selectDirectoryDeletionObserver(t *testing.T, x managedDirectoryDeletionFixture, policy ssopg.DirectorySyncAuthorization) *ssopg.DirectorySyncService {
	t.Helper()
	sync, err := x.provider.base.DirectorySync(x.scope.ConnectionID, policy)
	if err != nil {
		t.Fatal(err)
	}
	source, err := x.managed.SelectDirectoryStartSource(x.scope)
	if err != nil {
		t.Fatal(err)
	}
	sync, err = sync.WithManagedSCIMSource(source)
	if err != nil {
		t.Fatal(err)
	}
	return sync
}

func TestNativeObserveSCIMDeletionDirectoryWorkDeniesWithoutDisclosure(t *testing.T) {
	x := newManagedDirectoryDeletionFixture(t)
	f := x.provider.f
	_ = x.start(t)
	deletion := pendingDirectoryDeletion(t, x)
	before := managedDirectoryDeletionEffects(t, f)
	assertDenied := func(t *testing.T, selected *ssopg.DirectorySyncService, scope scimpostgres.ConnectionDeletionBulkScope) {
		t.Helper()
		if observed, err := selected.ObserveSCIMDeletionDirectoryWork(f.ctx, scope); err == nil || observed != (ssopg.DirectorySyncSCIMDeletionDirectoryWork{}) {
			t.Fatal("rejected observation disclosed directory work", err)
		}
	}
	for _, field := range []string{"tenant", "organization", "provider", "connection", "cascade", "generation", "aggregate", "trigger", "live-sibling"} {
		t.Run(field, func(t *testing.T) {
			changed := deletion
			switch field {
			case "tenant":
				changed.Connection.TenantID = "other-tenant"
			case "organization":
				changed.Connection.OrganizationID = "other-organization"
			case "provider":
				changed.Connection.ProviderID = "other-provider"
			case "connection":
				changed.Connection.ProviderConnectionID = "other-connection"
			case "cascade":
				changed.CascadeID = "other-cascade"
			case "generation":
				changed.Generation++
			case "aggregate":
				changed.AggregateVersion++
			case "trigger":
				changed.TriggerEventID = "other-trigger"
			case "live-sibling":
				changed.Connection = x.sibling.Connection.Scope()
			}
			assertDenied(t, x.sync, changed)
		})
	}
	for _, deniedAt := range []int{1, 2} {
		policy := &directoryDeletionObservationPolicy{deny: deniedAt}
		assertDenied(t, selectDirectoryDeletionObserver(t, x, policy), deletion)
		if policy.calls != deniedAt {
			t.Fatal("did not require current human authorization at both disclosure boundaries")
		}
	}
	withoutSource, err := x.provider.base.DirectorySync(x.scope.ConnectionID, managedDirectoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	assertDenied(t, withoutSource, deletion)
	ordinarySource, err := withoutSource.WithSCIMSource(x.groups)
	if err != nil {
		t.Fatal(err)
	}
	assertDenied(t, ordinarySource, deletion)
	sibling := x.sibling.Connection.Scope()
	siblingSource, err := x.managed.SelectDirectoryStartSource(scim.Scope{TenantID: sibling.TenantID, OrganizationID: sibling.OrganizationID,
		ProviderID: string(sibling.ProviderID), ConnectionID: string(sibling.ProviderConnectionID)})
	if err != nil {
		t.Fatal(err)
	}
	wrongSource, err := withoutSource.WithManagedSCIMSource(siblingSource)
	if err != nil {
		t.Fatal(err)
	}
	assertDenied(t, wrongSource, deletion)
	if after := managedDirectoryDeletionEffects(t, f); after != before {
		t.Fatal("denied reads changed protected effects or successful history")
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if observed, err := x.sync.ObserveSCIMDeletionDirectoryWork(ctx, deletion); !errors.Is(err, context.Canceled) || observed != (ssopg.DirectorySyncSCIMDeletionDirectoryWork{}) {
		t.Fatal("canceled read disclosed status or lost cancellation", err)
	}
	policy := &directoryDeletionObservationPolicy{check: func(call int) {
		if call == 2 {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET trigger_event_id=repeat('f',64) WHERE cascade_id=$1`, string(deletion.CascadeID)); err != nil {
				t.Fatal("select lost current deletion admission", err)
			}
		}
	}}
	assertDenied(t, selectDirectoryDeletionObserver(t, x, policy), deletion)
	if policy.calls != 2 {
		t.Fatal("status did not reach its disclosure recheck")
	}
}
