//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionAllowsExactIdleDirectoryCancellation(t *testing.T) {
	fixture := newDirectoryGroupApplyFixture(t)
	f := fixture.provider.f
	generation := fixture.start(t)
	worker := fixture.worker(t, fixture.sync)
	batch := fixture.batch(t, generation, sso.DirectoryMembershipAdd)
	applied, err := worker.Apply(f.ctx, generation.ID, batch)
	if err != nil || len(applied.ChildOutcomes) != 1 || applied.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the real directory child before provider deletion", err)
	}
	checkpoint, err := applied.NextCheckpoint(batch)
	if err != nil || checkpoint == generation.Checkpoint {
		t.Fatal("the original child did not establish its successor checkpoint", err)
	}
	before, err := fixture.sync.Status(f.ctx, generation.ID)
	if err != nil || before.Provider != sso.ProviderID(fixture.scope.ProviderID) || before.State != ssopg.DirectorySyncRunning ||
		before.Checkpoint != checkpoint || before.ReadCount != 1 || before.AppliedCount != 1 || before.RejectedCount != 0 {
		t.Fatal("observe the real running generation with its settled child", err)
	}
	var idle bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch IS NULL
 FROM sso_providers.directory_sync_generations
 WHERE generation_id=$1 AND tenant_id=$2 AND organization_id=$3 AND provider_id=$4 AND connection_id=$5`,
		string(generation.ID), string(fixture.scope.TenantID), string(fixture.scope.OrganizationID),
		string(fixture.scope.ProviderID), fixture.scope.ConnectionID).Scan(&idle); err != nil || !idle {
		t.Fatal("the selected generation still holds an outstanding batch", err)
	}
	assertDirectoryCancelGrantAndChildEffects(t, fixture)

	installNativeProviderDeletionHistory(t, f, true)
	deletion := nativeProviderDeletionService(t, fixture.provider.base, false)
	deleteRequest := sso.ProviderDeleteRequest{ProviderID: string(fixture.scope.ProviderID), ExpectedVersion: fixture.providerVersion}
	deleted, err := deletion.ProviderDelete(f.ctx, deleteRequest)
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("mark the exact directory provider deletion-pending", err)
	}
	if status, err := fixture.sync.Status(f.ctx, generation.ID); err != nil || status != before {
		t.Fatal("provider deletion automatically changed the idle directory generation", err)
	}

	other, err := fixture.provider.base.DirectorySync("other-directory-source", directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := other.CancelExact(f.ctx, generation.ID, before.Version); !errors.Is(err, sso.ErrForbidden) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Binding.CommandID != "" {
		t.Fatal("another connection canceled or disclosed the provider-owned generation", err)
	}
	if result, err := fixture.sync.CancelExact(f.ctx, generation.ID, generation.Version); !errors.Is(err, sso.ErrConflict) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("the stale pre-child version canceled the running generation", err)
	}
	denied, err := fixture.provider.base.DirectorySync(fixture.scope.ConnectionID, directoryAdminPolicy{deny: true})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := denied.CancelExact(f.ctx, generation.ID, before.Version); !errors.Is(err, sso.ErrForbidden) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Binding.CommandID != "" {
		t.Fatal("provider deletion bypassed current directory cancellation authority", err)
	}
	if status, err := fixture.sync.Status(f.ctx, generation.ID); err != nil || status != before {
		t.Fatal("rejected cancellations changed the original idle generation", err)
	}

	canceled, err := fixture.sync.CancelExact(f.ctx, generation.ID, before.Version)
	want := before
	want.State, want.Version = ssopg.DirectorySyncCanceled, before.Version+1
	if err != nil || canceled.Completion.Outcome != identity.CommitOutcomeCommitted || canceled.Completion.Validate() != nil || canceled.Generation != want {
		t.Fatal("exact idle cancellation after deletion did not preserve the original checkpoint and counts", err)
	}

	freshProvider, err := ssopg.NewProviderService(f.pool, fixture.provider.config,
		f.auth(string(fixture.scope.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("reconstruct the provider service with the original authority", err)
	}
	freshProvider, err = freshProvider.ForOrganization(string(fixture.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := freshProvider.DirectorySync(fixture.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := fresh.CancelExact(f.ctx, generation.ID, before.Version)
	if err != nil || !reflect.DeepEqual(replayed, canceled) {
		t.Fatal("a reconstructed service did not recover the same exact cancellation and completion", err)
	}
	if result, err := fresh.CancelExact(f.ctx, generation.ID, want.Version); !errors.Is(err, sso.ErrConflict) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another version reused the original cancellation or advanced it again", err)
	}
	if result, err := denied.CancelExact(f.ctx, generation.ID, before.Version); !errors.Is(err, sso.ErrForbidden) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Binding.CommandID != "" {
		t.Fatal("replaying the original cancellation bypassed current authority", err)
	}
	if result, err := other.CancelExact(f.ctx, generation.ID, before.Version); !errors.Is(err, sso.ErrForbidden) ||
		result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Binding.CommandID != "" {
		t.Fatal("replaying the original cancellation disclosed it to another connection", err)
	}

	future := fixture.batch(t, want, sso.DirectoryMembershipAdd)
	if result, err := fixture.worker(t, fresh).Apply(f.ctx, generation.ID, future); err == nil ||
		result.Checkpoint != ([32]byte{}) || len(result.ChildOutcomes) != 0 {
		t.Fatal("the canceled deletion-pending provider admitted or disclosed a new child", err)
	}
	if result, err := fresh.Start(f.ctx, ssopg.DirectorySyncStartRequest{
		ProviderID: before.Provider, ProviderVersion: fixture.providerVersion + 1, MappingVersion: before.MappingVersion,
		Mode: ssopg.DirectorySyncApply, Key: directoryGenerationKey(t, "provider-deletion-no-directory-successor"),
	}); err == nil || result.Generation != (ssopg.DirectorySyncGeneration{}) || result.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a canceled generation let the deletion-pending provider start a successor", err)
	}
	if status, err := fresh.Status(f.ctx, generation.ID); err != nil || status != want {
		t.Fatal("replay or rejected work changed the retained canceled generation", err)
	}
	assertDirectoryCancelGrantAndChildEffects(t, fixture)

	deleteReplay, err := nativeProviderDeletionService(t, freshProvider, false).ProviderDelete(f.ctx, deleteRequest)
	if err != nil || !reflect.DeepEqual(deleteReplay, deleted) {
		t.Fatal("directory cancellation changed the original pending provider deletion", err)
	}
	var enabled, noPendingBatch bool
	var providerVersion, cascadeState string
	var cascadeID []byte
	var generations, pendingConsumers, pendingSSO, cancellationAudits, cancellationEvents, terminalEvents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.enabled,p.metadata_version::text,p.deletion_cascade_id,c.state,
 (SELECT count(*) FROM sso_providers.directory_sync_generations g
   WHERE g.tenant_id=p.tenant_id AND g.organization_id=p.organization_id AND g.provider_id=p.provider_id),
 (SELECT g.pending_batch IS NULL FROM sso_providers.directory_sync_generations g WHERE g.generation_id=$4),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u
   WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.state='pending'),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u
   WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='sso' AND u.state='pending'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-cancel' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.cancellation_requested.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
		string(fixture.scope.TenantID), string(fixture.scope.OrganizationID), string(fixture.scope.ProviderID), string(generation.ID)).
		Scan(&enabled, &providerVersion, &cascadeID, &cascadeState, &generations, &noPendingBatch,
			&pendingConsumers, &pendingSSO, &cancellationAudits, &cancellationEvents, &terminalEvents); err != nil || enabled ||
		providerVersion != strconv.FormatUint(fixture.providerVersion+1, 10) || base64.RawURLEncoding.EncodeToString(cascadeID) != string(deleted.Cascade.CascadeID) ||
		cascadeState != "pending" || generations != 1 || !noPendingBatch || pendingConsumers != 9 || pendingSSO != 1 ||
		cancellationAudits != 1 || cancellationEvents != 1 || terminalEvents != 0 {
		t.Fatal("idle directory cancellation changed provider denial, duplicated work, or fabricated SSO/cascade closure",
			generations, pendingConsumers, pendingSSO, cancellationAudits, cancellationEvents, terminalEvents, err)
	}
}
