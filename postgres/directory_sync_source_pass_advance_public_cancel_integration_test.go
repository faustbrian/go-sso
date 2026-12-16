//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassPublicResumeClosesCanceledSelectedPrefix(t *testing.T) {
	// This fixture uses the public selected Start. It creates no User child
	// receipts or source memberships before the first public Advance.
	j := newDirectorySourcePassActiveAdmissionJourney(t)
	f := j.fixture.provider.f
	before, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	frontier := directorySourcePassAdvanceFrontier(t, j, before)
	storedFrontier := captureDirectorySourcePassFinishStoredFrontier(t, j)
	if frontier.Phase != "users-start" || len(frontier.Cursor) == 0 {
		t.Fatal("public Start did not retain the actual first User selector")
	}
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	page, err := j.config.Source.ReadSealedDirectoryUserInventoryStart(f.ctx, frontier.Cursor, budget)
	if err != nil || !page.Complete || len(page.Users) != 3 || page.Epoch.Revision != frontier.Epoch {
		t.Fatal("read the genuine original bounded first User page", err)
	}
	var selected []scimpostgres.DirectoryUserInventoryEntry
	for _, entry := range page.Users {
		if entry.ResourceID == j.fixture.userID {
			continue
		}
		if (entry.ResourceID != j.users[0] && entry.ResourceID != j.users[1]) ||
			entry.State != scimpostgres.DirectoryMembershipUserActive || entry.UserID != identity.UserID(entry.ResourceID) {
			t.Fatal("native page selected a User outside the existing explicit mapping")
		}
		attribution := captureDirectoryUserDriftState(t, j.fixture, before.ID, entry.ResourceID).attribution
		if attribution.Local || attribution.OtherSource || attribution.Membership.Member.Active ||
			attribution.Membership.Member.Version != 0 || attribution.Membership.ContributionActive || attribution.Membership.ContributionVersion != 0 {
			t.Fatal("selected Users must have genuinely absent original membership")
		}
		selected = append(selected, entry)
	}
	if len(selected) != 2 || selected[0].ResourceID >= selected[1].ResourceID {
		t.Fatal("native page did not retain two eligible Users in original source order")
	}
	local := captureDirectoryUserDriftState(t, j.fixture, before.ID, j.fixture.userID).attribution
	if !local.Local || !local.Membership.Member.Active || local.Membership.ContributionActive {
		t.Fatal("independent Local-only membership is not a genuine preservation control")
	}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: before.ID, ProviderID: before.Provider,
		ExpectedVersion: before.Version, UserBudget: budget, GroupBudget: budget, MaximumEdges: 50}
	loss, fault := providerLossService(t, f, j.fixture.provider.config, "INSERT INTO organization.directory_membership_grants")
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
		t.Fatal("actual first User COMMIT acknowledgment was not lost before the suffix", err)
	}
	held, err := j.fixture.sync.Status(f.ctx, before.ID)
	if err != nil || held.State != ssopg.DirectorySyncReconciling || held.Version != before.Version+1 ||
		held.Checkpoint != before.Checkpoint || held.ReadCount != before.ReadCount ||
		held.AppliedCount != before.AppliedCount || held.RejectedCount != before.RejectedCount ||
		captureDirectorySourcePassFinishStoredFrontier(t, j) != storedFrontier {
		t.Fatal("unknown first User did not retain the exact uncounted selected hold", err)
	}
	var pending, marker, original []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch,source_pass_pending_page,pending_original
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(before.ID)).Scan(&pending, &marker, &original); err != nil ||
		len(marker) != 32 || !bytes.Equal(marker, pending) || len(original) == 0 || len(original) > 1116205 {
		t.Fatal("lost acknowledgment did not retain the actual selected original", err)
	}
	defer clear(original)
	var commands, committed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER (WHERE state='committed')
 FROM identity.commands WHERE tenant_id=$1 AND purpose=$2`, string(j.scope.TenantID),
		sso.DirectoryUserAdmissionOperation().OperationID).Scan(&commands, &committed); err != nil || commands != 1 || committed != 1 {
		t.Fatal("held selection must have one real committed prefix and a genuinely unreserved suffix", err)
	}
	var encoded []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND state='committed'`, string(j.scope.TenantID),
		sso.DirectoryUserAdmissionOperation().OperationID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	var child identity.CommandResult
	if json.Unmarshal(encoded, &child) != nil || child.Validate() != nil || child.Outcome != identity.CommitOutcomeCommitted ||
		child.Binding.UserID != selected[0].UserID || child.Binding.ActorID != directoryTestActor || child.Feature == nil ||
		child.Feature.BeforeVersion != 0 || child.Feature.AfterVersion != 1 {
		t.Fatal("committed prefix lost its genuine first mapped User receipt")
	}
	prefix := captureDirectoryUserDriftState(t, j.fixture, before.ID, selected[0].ResourceID).attribution
	suffix := captureDirectoryUserDriftState(t, j.fixture, before.ID, selected[1].ResourceID).attribution
	if !prefix.Membership.Member.Active || !prefix.Membership.ContributionActive ||
		suffix.Membership.Member.Active || suffix.Membership.Member.Version != 0 || suffix.Membership.ContributionActive {
		t.Fatal("lost acknowledgment did not leave exactly the first native membership committed")
	}
	domain := captureDirectorySourcePassFinishOwnedState(t, j)
	children := directorySourcePassAdvanceChildren(t, j)
	var auditsBefore, eventsBefore int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-cancel' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.cancellation_requested.v1')`).Scan(&auditsBefore, &eventsBefore); err != nil {
		t.Fatal(err)
	}
	cancellation, err := j.fixture.sync.CancelExact(f.ctx, held.ID, held.Version)
	wantCanceling := held
	wantCanceling.State, wantCanceling.Version = ssopg.DirectorySyncCanceling, held.Version+1
	if err != nil || cancellation.Completion.Validate() != nil || cancellation.Completion.Outcome != identity.CommitOutcomeCommitted ||
		cancellation.Generation != wantCanceling {
		t.Fatal("public cancellation did not retain the exact selected generation in canceling", err)
	}
	var canceledMarker, canceledOriginal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_pass_pending_page,pending_original
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(before.ID)).Scan(&canceledMarker, &canceledOriginal); err != nil ||
		!bytes.Equal(canceledMarker, marker) || !bytes.Equal(canceledOriginal, original) {
		t.Fatal("public cancellation replaced the selected original", err)
	}
	clear(canceledOriginal)
	// The public recovery entry point must decode selected v2 custody, recover
	// only this committed receipt, and close cancellation without executing the
	// absent suffix or installing the proposed page successor.
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ResumeGeneration(f.ctx, before.ID)
	if !errors.Is(err, sso.ErrDirectoryReconciliation) || result.Checkpoint != ([32]byte{}) || len(result.ChildOutcomes) != 1 ||
		!reflect.DeepEqual(result.ChildOutcomes[0], child) {
		t.Fatal("public selected cancellation did not reconcile exactly its genuine committed prefix", err)
	}
	closed, err := j.fixture.sync.Status(f.ctx, before.ID)
	wantClosed := wantCanceling
	wantClosed.State, wantClosed.Version = ssopg.DirectorySyncCanceled, wantCanceling.Version+1
	if err != nil || closed != wantClosed {
		t.Fatal("public selected cancellation did not close once without checkpoint or counter progress", err)
	}
	var wiped bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch IS NULL AND pending_original IS NULL
 AND source_pass_pending_page IS NULL AND source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(before.ID)).Scan(&wiped); err != nil || !wiped {
		t.Fatal("public cancellation retained selected or prepared custody", err)
	}
	localAfter := captureDirectoryUserDriftState(t, j.fixture, before.ID, j.fixture.userID).attribution
	if captureDirectorySourcePassFinishStoredFrontier(t, j) != storedFrontier ||
		captureDirectorySourcePassFinishOwnedState(t, j) != domain || directorySourcePassAdvanceChildren(t, j) != children ||
		localAfter.Membership != local.Membership || localAfter.Local != local.Local || localAfter.OtherSource != local.OtherSource ||
		localAfter.OrganizationVersion != local.OrganizationVersion+1 || localAfter.CredentialVersion != local.CredentialVersion {
		t.Fatal("canceled recovery advanced the original frontier, renewed its cutoff, executed the suffix or changed unrelated memberships")
	}
	var cancelAudits, cancelEvents, childAudits, childEvents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-cancel' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.cancellation_requested.v1'),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.membership_changed.v1')`,
		sso.DirectoryUserAdmissionOperation().OperationID).Scan(&cancelAudits, &cancelEvents, &childAudits, &childEvents); err != nil ||
		cancelAudits != auditsBefore+1 || cancelEvents != eventsBefore+1 || childAudits != 1 || childEvents != 1 {
		t.Fatal("public cancellation lost or duplicated native cancellation or committed-prefix audit/lifecycle effects", err)
	}
	stable := captureDirectoryMixedDriftState(t, j)
	if _, err := retainedPendingMixedWorker(t, j, j.scope, j.config).ResumeGeneration(f.ctx, before.ID); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("closed selected custody resumed again", err)
	}
	replay, err := j.fixture.sync.CancelExact(f.ctx, held.ID, held.Version)
	if err != nil || !reflect.DeepEqual(replay.Completion, cancellation.Completion) || replay.Generation != closed {
		t.Fatal("exact public cancellation replay replaced its original native receipt or terminal projection", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, stable)
}
