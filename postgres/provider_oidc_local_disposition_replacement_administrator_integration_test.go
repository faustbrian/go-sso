//go:build integration

package postgres_test

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Requires the closed kernel Work witness; generic recovery must not adopt
// another historical actor or treat the original operator as the new admin.
func TestNativeOIDCLocalDispositionReplacementAdministratorPreservesOriginalActors(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixtureWithTakeover(t, true)
	f := x.x.start.enable.f
	tenant := x.x.start.config.TenantID
	org := string(x.x.start.enable.proof.OrganizationID)
	const replacement = "local-custody-replacement-admin"
	// This native helper creates only the real fixture identity/session.
	// The predecessor receipts and organization grant are native commands.
	f.seedUser(t, tenant, replacement)
	selectAdmin := func(organizationID string, deny bool) *ssopg.ProviderOIDCLocalDispositionService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.x.start.enable.config,
			f.auth(string(tenant), replacement), "127.0.0.1")
		if err != nil {
			t.Fatal("compose the distinct real administrator session", err)
		}
		base = withProviderUpdateOwner(t, base)
		base, err = base.ForOrganization(organizationID)
		if err != nil {
			t.Fatal(err)
		}
		service, err := ssopg.NewProviderOIDCLocalDispositionService(
			nativeProviderDeletionService(t, base, deny), x.x.start.service)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	assertDenied := func(service *ssopg.ProviderOIDCLocalDispositionService) {
		t.Helper()
		result, err := service.Erase(f.ctx, x.request)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("missing current organization authority allowed local disposition")
		}
		var retained bool
		err = f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition='retained'
 AND token_ciphertext IS NOT NULL AND local_disposition_command_id IS NULL
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
			string(tenant), string(x.request.Callback)).Scan(&retained)
		if err != nil || !retained || x.snapshot(t) != x.preserved || x.x.posts.Load() != 2 {
			t.Fatal("denied administrator changed protected original custody", err)
		}
	}
	assertDenied(selectAdmin(org, false))
	foreign, err := ssopg.NewProviderService(f.pool, x.x.start.enable.config,
		f.auth("org-test-other", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose the existing foreign-tenant session", err)
	}
	foreign = withProviderUpdateOwner(t, foreign)
	foreign, err = foreign.ForOrganization(org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssopg.NewProviderOIDCLocalDispositionService(
		nativeProviderDeletionService(t, foreign, false), x.x.start.service); err == nil {
		t.Fatal("foreign-tenant administrator acquired the original login owner")
	}
	var versionText string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), org).Scan(&versionText); err != nil {
		t.Fatal("observe the real current organization before granting administration", err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(tenant), replacement, organization.RoleAdministrator, version)
	var currentAdministrator bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM organization.memberships
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND role=$4 AND state='active')`,
		string(tenant), org, replacement, string(organization.RoleAdministrator)).Scan(&currentAdministrator); err != nil || !currentAdministrator {
		t.Fatal("establish the real replacement administrator membership", err)
	}
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT binding FROM sso_providers.credential_effects
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND command_id=$4
 UNION ALL SELECT binding FROM sso_providers.command_effects
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND command_id IN ($5,$6,
 (SELECT command_id FROM sso_providers.provider_deletion_cascades
  WHERE cascade_id=decode(translate($7,'-_','+/')||'==','base64') AND generation=1))`,
		string(tenant), org, string(x.request.ProviderID), string(x.request.Rotation),
		string(x.request.Enable), string(x.request.Disable), string(x.request.CascadeID))
	if err != nil {
		t.Fatal("observe the actual retained predecessor actors", err)
	}
	count := 0
	for rows.Next() {
		var wire []byte
		var original identity.CommandBinding
		if rows.Scan(&wire) != nil || json.Unmarshal(wire, &original) != nil ||
			original.TenantID != tenant || original.RecordID != string(x.request.ProviderID) ||
			original.ActorKind != authorization.SubjectUser || original.UserID != identity.UserID(original.ActorID) ||
			original.ActorID == identity.ActorID(replacement) {
			rows.Close()
			t.Fatal("replacement administrator must not replace any retained predecessor actor")
		}
		count++
	}
	rows.Close()
	if rows.Err() != nil || count != 4 {
		t.Fatal("retain all four real historical operator bindings", rows.Err())
	}
	assertDenied(selectAdmin(org, true))
	assertDenied(selectAdmin("01ARZ3NDEKTSV4RRFFQ69G5FAW", false))
	result, err := selectAdmin(org, false).Erase(f.ctx, x.request)
	if err != nil || result.Binding.UserID != identity.UserID(replacement) ||
		result.Binding.ActorID != identity.ActorID(replacement) {
		t.Fatal("current independent administrator must dispose original custody without adopting predecessor identity", err)
	}
	x.assertCommitted(t, result)
	replayed, err := selectAdmin(org, false).Erase(f.ctx, x.request)
	if err != nil || !reflect.DeepEqual(replayed, result) {
		t.Fatal("replacement administrator lost its own exact native disposition receipt", err)
	}
	x.assertCommitted(t, replayed)
}
