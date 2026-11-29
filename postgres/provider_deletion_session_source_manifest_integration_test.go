//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

type providerDeletionSessionSourceManifestProfile interface {
	WithProviderDeletionSessionSourceManifest() (*ssopg.ProviderService, error)
}

type providerDeletionSessionSourceManifestObserver interface {
	ObserveProviderDeletionSessionSourceManifest(context.Context, sso.ProviderID, organization.CascadeID, uint64) (ssopg.ProviderDeletionSessionSourceManifest, error)
}

func TestNativeProviderDeletionSessionSourceManifest(t *testing.T) {
	t.Run("oidc", func(t *testing.T) {
		x, provider := newNativeProviderDeletionFixture(t)
		installProviderDeletionSessionSourceManifest(t, x.f)
		assertNativeProviderDeletionSessionSourceManifest(t, x, sso.ProviderDeleteRequest{
			ProviderID: string(provider), ExpectedVersion: 3,
		}, false)
	})

	t.Run("saml-without-idp-storage", func(t *testing.T) {
		x := newProviderSAMLActivationFixture(t)
		installNativeProviderDeletionHistory(t, x.f, false)
		var noIDPStorage bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT to_regclass('sso_providers.saml_idp_confirmations') IS NULL`).Scan(&noIDPStorage); err != nil || !noIDPStorage {
			t.Fatal("establish native SAML provider without optional IdP confirmation storage", err)
		}
		installProviderDeletionSessionSourceManifest(t, x.f)
		assertNativeProviderDeletionSessionSourceManifest(t, x, sso.ProviderDeleteRequest{
			ProviderID: x.request.ProviderID, ExpectedVersion: 2,
		}, true)
	})

	t.Run("legacy-no-backfill", func(t *testing.T) {
		x, provider := newNativeProviderDeletionFixture(t)
		request := sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}
		legacy := nativeProviderDeletionService(t, x.base, false)
		deleted, err := legacy.ProviderDelete(x.f.ctx, request)
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("legacy writer must admit the actual deletion without manifest history or opt-in", err)
		}
		if replay, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(x.f.ctx, request); err != nil || !reflect.DeepEqual(replay, deleted) {
			t.Fatal("legacy writer must recover its exact pending deletion before manifest installation", err)
		}
		installProviderDeletionSessionSourceManifest(t, x.f)
		if replay, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(x.f.ctx, request); err != nil || !reflect.DeepEqual(replay, deleted) {
			t.Fatal("installing manifest history must preserve default legacy deletion replay", err)
		}
		reader := reconstructProviderDeletionSessionSourceManifest(t, x, false)
		observer := providerDeletionSessionSourceManifestReader(t, reader)
		before := providerDeletionSessionSourceManifestState(t, x.f)
		manifest, err := observer.ObserveProviderDeletionSessionSourceManifest(x.f.ctx, provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation)
		if !errors.Is(err, sso.ErrUnavailable) || manifest != (ssopg.ProviderDeletionSessionSourceManifest{}) {
			t.Fatal("an opted-in reader must not invent or backfill applicability for an old cascade", err)
		}
		var noBackfill bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_source_manifests)`).Scan(&noBackfill); err != nil || !noBackfill {
			t.Fatal("migration, legacy replay or missing-manifest observation backfilled a current protocol", err)
		}
		if after := providerDeletionSessionSourceManifestState(t, x.f); after != before {
			t.Fatal("missing-manifest observation mutated the original pending deletion")
		}
		assertProviderDeletionSessionSourceManifestPending(t, x.f, deleted)
	})

	t.Run("missing-migration-rolls-back", func(t *testing.T) {
		x, provider := newNativeProviderDeletionFixture(t)
		var organizationBefore string
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`,
			x.proof.TenantID, x.proof.OrganizationID).Scan(&organizationBefore); err != nil {
			t.Fatal("observe actual organization epoch before missing manifest history", err)
		}
		writer := selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, x.base, false))
		result, err := writer.ProviderDelete(x.f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3})
		if !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(result, sso.ProviderDeleteResult{}) {
			t.Fatal("selected manifest writing without its migration must fail closed", err)
		}
		var rolledBack bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT p.enabled AND p.metadata_version=3 AND p.deletion_cascade_id IS NULL
 AND o.version::text=$4
 AND NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_cascades)
 AND NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers)
 AND NOT EXISTS(SELECT 1 FROM audit.records WHERE action='identity.sso.provider.delete' AND outcome=1)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic IN ('enterprise_provider.deletion_requested.v1','enterprise_provider.deleted.v1'))
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
			x.proof.TenantID, x.proof.OrganizationID, provider, organizationBefore).Scan(&rolledBack); err != nil || !rolledBack {
			t.Fatal("missing manifest migration retained a partial tombstone, authority epoch, pending consumer or success effect", err)
		}
	})
}

func installProviderDeletionSessionSourceManifest(t *testing.T, f *orgFixture) {
	t.Helper()
	history, err := (ssopg.ProviderDeletionSessionSourceManifestMigrationSource{Version: 867}).Load(f.ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load the optional native session source manifest history", err)
	}
	for _, step := range history {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install manifest history after actual deletion admission history without SP or IdP storage dependencies", err)
		}
	}
}

func selectProviderDeletionSessionSourceManifest(t *testing.T, service *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	profile, ok := any(service).(providerDeletionSessionSourceManifestProfile)
	if !ok {
		t.Fatal("native deletion has no explicit session source manifest opt-in")
	}
	selected, err := profile.WithProviderDeletionSessionSourceManifest()
	if err != nil || selected == nil || selected == service {
		t.Fatal("select an independent native deletion service with frozen session source applicability", err)
	}
	return selected
}

func providerDeletionSessionSourceManifestReader(t *testing.T, service *ssopg.ProviderService) providerDeletionSessionSourceManifestObserver {
	t.Helper()
	observer, ok := any(service).(providerDeletionSessionSourceManifestObserver)
	if !ok {
		t.Fatal("native deletion has no scoped read-only session source manifest observation")
	}
	return observer
}

func reconstructProviderDeletionSessionSourceManifest(t *testing.T, x providerEnableFixture, deny bool) *ssopg.ProviderService {
	t.Helper()
	base, err := ssopg.NewProviderService(x.f.pool, x.config, x.f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("reconstruct native provider service without an in-memory SAML IdP allowlist", err)
	}
	base, err = base.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal("bind reconstructed provider service to the original organization", err)
	}
	return selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, base, deny))
}

func assertNativeProviderDeletionSessionSourceManifest(t *testing.T, x providerEnableFixture, request sso.ProviderDeleteRequest, requiresIDP bool) {
	t.Helper()
	f := x.f
	writer := selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, x.base, false))
	deleted, err := writer.ProviderDelete(f.ctx, request)
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit actual native provider deletion with its frozen manifest", err)
	}
	reader := reconstructProviderDeletionSessionSourceManifest(t, x, false)
	observer := providerDeletionSessionSourceManifestReader(t, reader)
	want := ssopg.ProviderDeletionSessionSourceManifest{
		CascadeID: deleted.Cascade.CascadeID, Generation: deleted.Cascade.Generation,
		Version: 1, SP: true, IDP: requiresIDP,
	}
	before := providerDeletionSessionSourceManifestState(t, f)
	for range 2 {
		manifest, err := observer.ObserveProviderDeletionSessionSourceManifest(f.ctx, sso.ProviderID(request.ProviderID), deleted.Cascade.CascadeID, deleted.Cascade.Generation)
		if err != nil || manifest != want || !manifest.Requires(ssopg.ProviderDeletionSessionSP) || manifest.Requires(ssopg.ProviderDeletionSessionIDP) != requiresIDP || manifest.Requires(ssopg.ProviderDeletionSessionSource(0)) {
			t.Fatal("reconstructed service did not recover the exact frozen protocol-derived source applicability", err)
		}
	}
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{sso.ProviderID(request.ProviderID), deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
		{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
		{sso.ProviderID(request.ProviderID), organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
	} {
		manifest, err := observer.ObserveProviderDeletionSessionSourceManifest(f.ctx, scope.provider, scope.cascade, scope.generation)
		if !errors.Is(err, sso.ErrForbidden) || manifest != (ssopg.ProviderDeletionSessionSourceManifest{}) {
			t.Fatal("wrong provider, cascade or generation disclosed session source applicability", err)
		}
	}
	denied := reconstructProviderDeletionSessionSourceManifest(t, x, true)
	manifest, err := providerDeletionSessionSourceManifestReader(t, denied).ObserveProviderDeletionSessionSourceManifest(f.ctx, sso.ProviderID(request.ProviderID), deleted.Cascade.CascadeID, deleted.Cascade.Generation)
	if !errors.Is(err, sso.ErrForbidden) || manifest != (ssopg.ProviderDeletionSessionSourceManifest{}) {
		t.Fatal("currently denied deletion authority disclosed a frozen session source manifest", err)
	}
	if after := providerDeletionSessionSourceManifestState(t, f); after != before {
		t.Fatal("manifest observation changed provider, deletion, receipt, audit, outbox or manifest state")
	}
	if replay, err := reader.ProviderDelete(f.ctx, request); err != nil || !reflect.DeepEqual(replay, deleted) {
		t.Fatal("manifest selection changed the original exact deletion replay", err)
	}
	for _, statement := range []string{
		`UPDATE sso_providers.provider_deletion_session_source_manifests SET required_streams=required_streams`,
		`DELETE FROM sso_providers.provider_deletion_session_source_manifests`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, statement+` WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND generation=1`, string(deleted.Cascade.CascadeID))
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "provider_deletion_session_source_manifest_guard" {
			t.Fatal("even an exact admitted manifest must remain append-only", err)
		}
	}
	assertProviderDeletionSessionSourceManifestPending(t, f, deleted)
}

func providerDeletionSessionSourceManifestState(t *testing.T, f *orgFixture) string {
	t.Helper()
	var digest string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.provider_id) FROM sso_providers.providers p),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.cascade_id) FROM sso_providers.provider_deletion_cascades c),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.cascade_id,u.consumer_id) FROM sso_providers.provider_deletion_consumers u),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.cascade_id,m.generation) FROM sso_providers.provider_deletion_session_source_manifests m),
 (SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM outbox_messages e)
 )::text)`).Scan(&digest); err != nil {
		t.Fatal("observe actual deletion and manifest custody without disclosing configuration or credentials", err)
	}
	return digest
}

func assertProviderDeletionSessionSourceManifestPending(t *testing.T, f *orgFixture, deleted sso.ProviderDeleteResult) {
	t.Helper()
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_cascades c
 WHERE c.cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND c.generation=$2`,
		string(deleted.Cascade.CascadeID), deleted.Cascade.Generation).Scan(&pending); err != nil || !pending {
		t.Fatal("a source manifest acknowledged a consumer or fabricated terminal provider deletion", err)
	}
}
