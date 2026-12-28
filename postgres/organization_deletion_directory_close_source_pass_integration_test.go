//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func sourcePassDirectoryClose(t *testing.T, j directoryMixedJourney) *ssopg.OrganizationDeletionDirectoryClose {
	t.Helper()
	config := j.fixture.provider.config
	closer, err := ssopg.NewOrganizationDeletionDirectoryClose(j.fixture.provider.f.pool, ssopg.OrganizationDeletionDirectoryCloseConfig{
		ActorID: organizationDeletionSCIMActor, Authorization: organizationDeletionSCIMPolicy{}, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Coordinator: config.Coordinator,
	})
	if err != nil {
		t.Fatal(err)
	}
	return closer
}

type sourcePassGenerationState struct {
	state                         string
	version                       string
	batch, page, original, marker bool
}

func readSourcePassGeneration(t *testing.T, f *orgFixture, id identity.CommandID) sourcePassGenerationState {
	t.Helper()
	var g sourcePassGenerationState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version::text,pending_batch IS NOT NULL,source_pass_pending_page IS NOT NULL,pending_original IS NOT NULL,
 source_pass_prepared_marker IS NOT NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(id)).
		Scan(&g.state, &g.version, &g.batch, &g.page, &g.original, &g.marker); err != nil {
		t.Fatal(err)
	}
	return g
}

// A source pass generation holding a selected page when its organization is
// archived closes in two transitions: to canceling with the page kept, as
// the selected-hold guard requires, then to canceled with the page, batch
// and original custody dropped.
func TestOrganizationDeletionDirectoryCloseClosesASelectedSourcePassHold(t *testing.T) {
	j := newDirectorySourcePassActiveAdmissionJourney(t)
	f := j.fixture.provider.f
	before, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}

	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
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
	if _, err := worker.AdvanceSourcePassPage(f.ctx, request); !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) {
		t.Fatal("hold a selected source pass page", err)
	}
	held := readSourcePassGeneration(t, f, before.ID)
	if held.state != "reconciling" || !held.batch || !held.page || !held.original {
		t.Fatal("the generation does not hold a selected page", held)
	}
	deletion := deleteOrganizationOn(t, f, scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID, ConnectionID: j.scope.ConnectionID})
	closer := sourcePassDirectoryClose(t, j)
	r := ssopg.OrganizationDeletionDirectoryCloseRequest{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
		CascadeID: deletion.CascadeID, Generation: deletion.Generation, GenerationID: before.ID}
	first, err := closer.Close(f.ctx, r)
	if err != nil || first.Closed || first.State != ssopg.DirectorySyncCanceling {
		t.Fatal("the selected hold did not move to canceling first", first, err)
	}
	if g := readSourcePassGeneration(t, f, before.ID); !g.batch || !g.page {
		t.Fatal("the first transition dropped the held page", g)
	}
	second, err := closer.Close(f.ctx, r)
	if err != nil || !second.Closed || second.State != ssopg.DirectorySyncCanceled {
		t.Fatal("the canceling source pass generation was not closed", second, err)
	}
	if g := readSourcePassGeneration(t, f, before.ID); g.batch || g.page || g.original {
		t.Fatal("the close kept held custody", g)
	}
}

// A running source pass generation with a prepared selection closes as
// canceled in one transition; the guard wipes the prepared custody.
func TestOrganizationDeletionDirectoryCloseClosesAPreparedSourcePass(t *testing.T) {
	x := newDirectorySourcePassAdvanceJourney(t)
	j, f := x.journey, x.journey.fixture.provider.f
	request := directorySourcePassAdvanceRequest(x)
	users, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("retain the terminal before selecting Groups", err)
	}
	request.ExpectedVersion = users.Completion.Feature.AfterVersion
	request.UserBudget.Resources = 2
	loss, fault := providerLossService(t, f, j.fixture.provider.config, "UPDATE identity.commands SET command_plan=")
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
	if _, err := worker.AdvanceSourcePassPage(f.ctx, request); !fault.lost.Load() || err == nil {
		t.Fatal("leave a prepared selection before the first hold", err)
	}
	prepared := readSourcePassGeneration(t, f, request.GenerationID)
	if prepared.state != "running" || prepared.batch || !prepared.marker {
		t.Fatal("the generation does not hold a prepared selection", prepared)
	}
	deletion := deleteOrganizationOn(t, f, scim.Scope{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID, ConnectionID: j.scope.ConnectionID})
	closer := sourcePassDirectoryClose(t, j)
	got, err := closer.Close(f.ctx, ssopg.OrganizationDeletionDirectoryCloseRequest{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
		CascadeID: deletion.CascadeID, Generation: deletion.Generation, GenerationID: request.GenerationID})
	if err != nil || !got.Closed || got.State != ssopg.DirectorySyncCanceled {
		t.Fatal("the prepared source pass was not closed in one transition", got, err)
	}
	if g := readSourcePassGeneration(t, f, request.GenerationID); g.marker || g.batch || g.page {
		t.Fatal("the close kept prepared custody", g)
	}
}
