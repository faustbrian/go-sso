//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func directoryUserInventoryPageFixture(t *testing.T) directoryGroupApplyFixture {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 688}).Load(context.Background())
	if err != nil {
		t.Fatal("load the published native source epoch expansion", err)
	}
	return newDirectoryGroupApplyFixture(t, organizationpg.DirectoryMembershipMigrationSource{Version: 687}, migrationList(history[len(history)-1:]))
}

func directoryUserInventoryPageCreate(t *testing.T, x directoryGroupApplyFixture, name string) string {
	t.Helper()
	created, err := x.native.Execute(x.provider.f.ctx, scim.Request{Operation: scim.UserCreate, Credential: x.bearer,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `"}`)})
	if err != nil {
		t.Fatal("create an unknown User through the native SCIM API", err)
	}
	return directoryFixtureSCIMID(t, created, 201)
}

func directoryUserInventoryPageActivate(t *testing.T, x directoryGroupApplyFixture) {
	t.Helper()
	user, err := x.native.Execute(x.provider.f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: x.userID})
	if err != nil {
		t.Fatal(err)
	}
	active, err := x.native.Execute(x.provider.f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: x.userID,
		IfMatch: user.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`)})
	if err != nil || active.Status != 200 {
		t.Fatal("give the selected original User explicit source activity", err)
	}
}

func TestNativeDirectoryUserInventoryDriftPageTraversesLargerThanCompleteBudgetWithoutEffects(t *testing.T) {
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	wantIDs := []string{x.userID}
	for i := range 129 {
		wantIDs = append(wantIDs, directoryUserInventoryPageCreate(t, x, fmt.Sprintf("PagedUnknown%03d", i)))
	}
	directoryUserInventoryPageActivate(t, x)
	slices.Sort(wantIDs)
	generation := x.start(t)
	inspector := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	request := directoryUserInventoryDriftRequest(generation)
	before := captureDirectoryUserInventoryDriftState(t, x)
	if report, err := inspector.ObserveInventoryDrift(f.ctx, request); err != nil || report.Complete || report.Users != nil {
		t.Fatal("the legacy complete reader must retain its bounded over-budget result", err)
	}
	request.Budget.Resources = 32
	page, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || page.Complete || len(page.Users) != 32 || page.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("a source larger than the complete budget did not expose a bounded first preview", err)
	}
	epoch := page.Epoch
	var gotIDs []string
	for reads := 0; ; reads++ {
		if reads > 5 || page.Epoch != epoch || len(page.Users) > request.Budget.Resources {
			t.Fatal("paging lost its original epoch or bounded progress")
		}
		for _, entry := range page.Users {
			gotIDs = append(gotIDs, entry.Source.ResourceID)
			if entry.Source.ResourceID == x.userID {
				if entry.Drift.Kind != scimorganization.DirectoryMembershipDriftMissingSourceGrant || !entry.Drift.LocalGrant {
					t.Fatal("paged inspection lost exact independent attribution")
				}
			} else if entry.Drift != (ssopg.DirectoryUserDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}) {
				t.Fatal("unproven User activity gained attribution or inferred a removal")
			}
		}
		if page.Complete {
			if page.Next != (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
				t.Fatal("an exhausted preview issued another successor")
			}
			break
		}
		cursor := page.Next
		page, err = inspector.ContinueInventoryDriftPage(f.ctx, cursor, request.Budget)
		if err != nil {
			t.Fatal("continue the original admitted preview", err)
		}
		if replay, err := inspector.ContinueInventoryDriftPage(f.ctx, cursor, request.Budget); err != nil || !reflect.DeepEqual(replay, page) {
			t.Fatal("retrying a read-only cursor consumed it or changed the selected page", err)
		}
	}
	if !slices.Equal(gotIDs, wantIDs) || captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("paged inspection omitted, duplicated or reordered native Users, or changed protected state")
	}
}

func TestNativeDirectoryUserInventoryDriftPageBudgetForeignCursorAndDistinctPermission(t *testing.T) {
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	directoryUserInventoryPageCreate(t, x, "PagedSecond")
	generation := x.start(t)
	request := directoryUserInventoryDriftRequest(generation)
	request.Budget.Resources = 1
	inspector := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	worker, targeted := directoryUserDriftWorkers(t, x, x.userID)
	before := captureDirectoryUserInventoryDriftState(t, x)
	for _, denied := range []*ssopg.DirectoryUserSyncService{worker, targeted} {
		if page, err := denied.ObserveInventoryDriftPage(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
			t.Fatal("Apply or target-known inspection disclosed an inventory page", err)
		}
	}
	overflow := request
	overflow.Budget.Bytes = 1
	if page, err := inspector.ObserveInventoryDriftPage(f.ctx, overflow); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("byte overflow disclosed a prefix, epoch or successor", err)
	}
	page, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || page.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("start the original page selection", err)
	}
	foreign := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	if got, err := foreign.ContinueInventoryDriftPage(f.ctx, page.Next, request.Budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("another service instance adopted original in-process custody", err)
	}
	if got, err := inspector.ContinueInventoryDriftPage(f.ctx, page.Next, overflow.Budget); err != nil || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("continuation byte overflow disclosed a usable prefix", err)
	}
	if got, err := inspector.ContinueInventoryDriftPage(f.ctx, page.Next, request.Budget); err != nil || len(got.Users) != 1 {
		t.Fatal("byte overflow consumed the original cursor", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("page admission or rejected continuation changed protected state")
	}
}

func TestNativeDirectoryUserInventoryDriftPageRejectsChangedSourceGenerationAndPermission(t *testing.T) {
	for _, mutation := range []string{"source epoch", "generation", "inspection permission"} {
		t.Run(mutation, func(t *testing.T) {
			x := directoryUserInventoryPageFixture(t)
			f := x.provider.f
			directoryUserInventoryPageCreate(t, x, "PagedOriginalSecond")
			generation := x.start(t)
			authorize := directoryUserInventoryInspectionPolicy(x)
			denied := false
			policy := directoryUserPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if denied {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				}
				return authorize(ctx, d, epoch)
			})
			inspector := directoryUserInventoryInspector(t, x, f.pool, policy)
			request := directoryUserInventoryDriftRequest(generation)
			request.Budget.Resources = 1
			first, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
			if err != nil || first.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
				t.Fatal("start the original page selection", err)
			}
			switch mutation {
			case "source epoch":
				directoryUserInventoryPageCreate(t, x, "PagedInsertedOutsideSelection")
			case "generation":
				if _, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID,
					ExpectedVersion: generation.Version, Key: directoryGenerationKey(t, "paged-cancel")}); err != nil {
					t.Fatal("cancel the actual generation", err)
				}
			case "inspection permission":
				denied = true
			}
			before := captureDirectoryUserInventoryDriftState(t, x)
			if got, err := inspector.ContinueInventoryDriftPage(f.ctx, first.Next, request.Budget); err == nil || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("changed original authority or source disclosed a page or successor", err)
			}
			if captureDirectoryUserInventoryDriftState(t, x) != before {
				t.Fatal("rejected continuation changed native state")
			}
		})
	}
}

func TestNativeDirectoryUserInventoryDriftPageRejectsChangesDuringFinalObservation(t *testing.T) {
	for _, mutation := range []string{"source outside page", "local attribution", "inspection permission"} {
		t.Run(mutation, func(t *testing.T) {
			x := directoryUserInventoryPageFixture(t)
			f := x.provider.f
			directoryUserInventoryPageActivate(t, x)
			generation := x.start(t)
			reads, denied, changed := 0, false, false
			var changeErr error
			tracer := directoryUserDriftAttributionTrace{read: func(ctx context.Context, _ pgx.TraceQueryStartData) {
				reads++
				if reads != 2 {
					return
				}
				switch mutation {
				case "source outside page":
					directoryUserInventoryPageCreate(t, x, "PagedInsertedDuringObservation")
					changed = true
				case "local attribution":
					result, err := f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active'`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.userID)
					changeErr, changed = err, err == nil && result.RowsAffected() == 1
				case "inspection permission":
					denied, changed = true, true
				}
			}}
			authorize := directoryUserInventoryInspectionPolicy(x)
			policy := directoryUserPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if denied {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				}
				return authorize(ctx, d, epoch)
			})
			inspector := directoryUserInventoryTracedInspector(t, x, tracer, policy)
			request := directoryUserInventoryDriftRequest(generation)
			request.Budget.Resources = 1
			got, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
			if !changed || changeErr != nil || reads != 2 {
				t.Fatal("the exact attribution boundary did not perform the fixture change", reads, changeErr)
			}
			if err == nil || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("a changed owner or permission during the final observation disclosed a preview", err)
			}
		})
	}
}

func TestNativeDirectoryUserInventoryDriftPageRetainsOriginalDeadline(t *testing.T) {
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	directoryUserInventoryPageCreate(t, x, "PagedDeadlineSecond")
	generation := x.start(t)
	authorize := directoryUserInventoryInspectionPolicy(x)
	var original time.Time
	policy := directoryUserPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		evidence, err := authorize(ctx, d, epoch)
		if original.IsZero() {
			original = time.Now().Add(250 * time.Millisecond)
			evidence.ValidUntil = original
		}
		return evidence, err
	})
	inspector := directoryUserInventoryInspector(t, x, f.pool, policy)
	request := directoryUserInventoryDriftRequest(generation)
	request.Budget.Resources = 1
	first, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || first.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("admit the short-lived original inspection", err)
	}
	<-time.After(time.Until(original) + 10*time.Millisecond)
	before := captureDirectoryUserInventoryDriftState(t, x)
	if got, err := inspector.ContinueInventoryDriftPage(f.ctx, first.Next, request.Budget); err == nil || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("a fresh policy decision renewed expired original inspection custody", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("expired inspection changed native state")
	}
}
