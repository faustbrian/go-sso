//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestNativeProviderDeletionSCIMDirectoryObservationPreparesExactRemoval(t *testing.T) {
	x := newNativeSCIMMembershipRemovalFixture(t, true)
	f, c := x.x.f, x.x.cascade
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	t.Cleanup(func() { _ = db.Close() })
	store, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	store, err = store.ForNamespace("sso_provider_directory_observation")
	if err != nil {
		t.Fatal(err)
	}
	var history migrationList
	for _, source := range []migrations.Source{
		organizationpg.TeamMigrationSource{Version: 890}, organizationpg.TeamLifecycleMigrationSource{Version: 891},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 892},
		organizationpg.SSOProviderDirectoryInventoryMigrationSource{MembershipGuardVersion: 893, TeamGuardVersion: 894, MembershipIndexVersion: 895, TeamIndexVersion: 896},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
	runner, err := migrations.NewRunner(history, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("install guarded provider directory inventory", err)
	}
	for _, variant := range []struct {
		name, actor    string
		deny, selected bool
	}{
		{"unselected", "owner", false, false}, {"denied-policy", "owner", true, true}, {"ordinary-member", "member", false, true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			service := nativeSCIMRetirementAdmin(t, x.x, f.pool, variant.actor, variant.deny, variant.selected)
			page, err := service.ObserveProviderSCIMDirectoryWork(f.ctx, x.x.provider, c.CascadeID, c.Generation, 1)
			if !errors.Is(err, sso.ErrForbidden) || len(page.Teams)+len(page.Memberships) != 0 || page.More {
				t.Fatal("unauthorized inventory disclosed directory work", err)
			}
		})
	}
	service := nativeSCIMRetirementAdmin(t, x.x, f.pool, "owner", false, true)
	page, err := service.ObserveProviderSCIMDirectoryWork(f.ctx, x.x.provider, c.CascadeID, c.Generation, 1)
	if err != nil || len(page.Teams) != 0 || len(page.Memberships) != 1 || !page.More || page.Memberships[0].Source.UserID != "member" {
		t.Fatal("selected owner did not observe bounded exact directory work", err)
	}
	if got, err := service.ObserveProviderSCIMDirectoryWork(f.ctx, x.x.provider, c.CascadeID, c.Generation+1, 1); !errors.Is(err, sso.ErrForbidden) || len(got.Memberships) != 0 || got.More {
		t.Fatal("a different generation disclosed retained directory work", err)
	}
	prepared, err := service.PrepareProviderSCIMMembershipTarget(f.ctx, x.x.provider, c.CascadeID, c.Generation, page.Memberships[0])
	if err != nil || !reflect.DeepEqual(prepared, x.target) {
		t.Fatal("SCIM owns the exact versions needed for the original removal", err)
	}
	wrong := page.Memberships[0]
	wrong.Source.ResourceID = "foreign-resource"
	if _, err := service.PrepareProviderSCIMMembershipTarget(f.ctx, x.x.provider, c.CascadeID, c.Generation, wrong); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("foreign directory projection disclosed a prepared target", err)
	}
	assertNativeSCIMMembershipRemoval(t, x, false)
	removed, err := service.RemoveProviderSCIMMembership(f.ctx, x.x.provider, c.CascadeID, c.Generation, prepared, "")
	if err != nil || removed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the observed exact target did not complete native removal", err)
	}
	assertNativeSCIMMembershipRemoval(t, x, true)
	next, err := service.ObserveProviderSCIMDirectoryWork(f.ctx, x.x.provider, c.CascadeID, c.Generation, 1)
	if err != nil || next.More || len(next.Teams) != 0 || len(next.Memberships) != 1 || next.Memberships[0].Source.UserID != "owner" {
		t.Fatal("retirement did not advance the observed active prefix", err)
	}
}
