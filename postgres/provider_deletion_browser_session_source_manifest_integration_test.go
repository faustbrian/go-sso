//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type browserSessionSourceManifestSelection interface {
	WithProviderDeletionSessionSourceManifest() (*ssopg.ProviderDeletionBrowserService, error)
}

func selectBrowserSessionSourceManifest(t *testing.T, service *ssopg.ProviderDeletionBrowserService) *ssopg.ProviderDeletionBrowserService {
	t.Helper()
	selection, ok := any(service).(browserSessionSourceManifestSelection)
	if !ok {
		t.Fatal("browser deletion has no explicit original session source manifest selection")
	}
	selected, err := selection.WithProviderDeletionSessionSourceManifest()
	if err != nil || selected == nil || selected == service {
		t.Fatal("select detached original browser session source manifest custody", err)
	}
	return selected
}

func TestNativeProviderDeletionBrowserSessionSourceManifest(t *testing.T) {
	t.Run("original-admission-and-restart", func(t *testing.T) {
		x, browser, request := newProviderDeletionBrowserFixture(t)
		installProviderDeletionSessionSourceManifest(t, x.f)
		before := providerDeletionBrowserCounts(t, x.f)
		writer := selectBrowserSessionSourceManifest(t, providerDeletionBrowserService(t, x, browser))
		deleted, err := writer.ProviderDelete(x.f.ctx, request)
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("original browser did not commit its exact pending deletion and session manifest", err)
		}
		var frozen bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT m.profile_version=1 AND m.protocol=p.protocol AND m.required_streams=1
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 JOIN sso_providers.provider_deletion_session_source_manifests m USING(cascade_id,generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3
 AND c.cascade_id=decode(translate($4,'-_','+/')||'==','base64') AND c.generation=$5
 AND m.consumer_id='identity/session'`, browser.TenantID, browser.OrganizationID, request.ProviderID,
			string(deleted.Cascade.CascadeID), deleted.Cascade.Generation).Scan(&frozen); err != nil || !frozen {
			t.Fatal("original browser did not durably freeze its exact generation's session source applicability", err)
		}
		state := providerDeletionSessionSourceManifestState(t, x.f)
		restarted := selectBrowserSessionSourceManifest(t, providerDeletionBrowserService(t, x, browser))
		if replay, err := restarted.ProviderDelete(x.f.ctx, request); err != nil || !reflect.DeepEqual(replay, deleted) {
			t.Fatal("restarted selected browser replaced its original pending deletion", err)
		}
		if providerDeletionSessionSourceManifestState(t, x.f) != state {
			t.Fatal("selected browser replay changed original deletion or manifest evidence")
		}
		assertProviderDeletionBrowserOnce(t, before, providerDeletionBrowserCounts(t, x.f), 1)
		assertProviderDeletionSessionSourceManifestPending(t, x.f, deleted)
	})

	t.Run("default-remains-unselected-and-late-selection-cannot-backfill", func(t *testing.T) {
		x, browser, request := newProviderDeletionBrowserFixture(t)
		installProviderDeletionSessionSourceManifest(t, x.f)
		legacy := providerDeletionBrowserService(t, x, browser)
		// Selecting a detached owner must not change the existing browser owner.
		_ = selectBrowserSessionSourceManifest(t, legacy)
		deleted, err := legacy.ProviderDelete(x.f.ctx, request)
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("default browser path no longer admits its original native deletion", err)
		}
		var empty bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_source_manifests)`).Scan(&empty); err != nil || !empty {
			t.Fatal("default browser unexpectedly selected a session source manifest", err)
		}
		before := providerDeletionSessionSourceManifestState(t, x.f)
		late := selectBrowserSessionSourceManifest(t, providerDeletionBrowserService(t, x, browser))
		if replay, err := late.ProviderDelete(x.f.ctx, request); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(replay, sso.ProviderDeleteResult{}) {
			t.Fatal("late selection changed the original browser request's frozen profile", err)
		}
		if replay, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(x.f.ctx, request); err != nil || !reflect.DeepEqual(replay, deleted) {
			t.Fatal("default browser replay lost its exact original deletion after late selection", err)
		}
		if providerDeletionSessionSourceManifestState(t, x.f) != before {
			t.Fatal("late selection backfilled or changed original browser deletion evidence")
		}
		assertProviderDeletionSessionSourceManifestPending(t, x.f, deleted)
	})

	t.Run("missing-migration-does-not-admit-partial-deletion", func(t *testing.T) {
		x, browser, request := newProviderDeletionBrowserFixture(t)
		before := providerDeletionBrowserCounts(t, x.f)
		writer := selectBrowserSessionSourceManifest(t, providerDeletionBrowserService(t, x, browser))
		deleted, err := writer.ProviderDelete(x.f.ctx, request)
		if !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(deleted, sso.ProviderDeleteResult{}) {
			t.Fatal("selected browser without manifest storage disclosed a deletion", err)
		}
		after := providerDeletionBrowserCounts(t, x.f)
		if after.cascades != before.cascades || after.effects != before.effects || after.consumers != before.consumers || after.audits != before.audits || after.requested != before.requested || after.terminal != before.terminal {
			t.Fatal("missing manifest migration retained a partial browser deletion effect")
		}
		var unchanged bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT NOT enabled AND metadata_version=2 AND deletion_cascade_id IS NULL FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("missing manifest migration changed the original disabled provider", err)
		}
	})
}
