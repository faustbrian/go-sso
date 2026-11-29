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

type oidcCredentialRetirementFixture struct {
	f               *orgFixture
	base            *ssopg.ProviderService
	config          ssopg.ProviderServiceConfig
	provider        sso.ProviderID
	request         sso.ProviderCredentialsRotateRequest
	rotation        sso.ProviderCredentialsRotateResult
	siblingRotation identity.CommandID
}

func newOIDCCredentialRetirementFixture(t *testing.T) oidcCredentialRetirementFixture {
	t.Helper()
	f, base, config := newProviderFixture(t)
	installProviderCredentials(t, f)
	installProviderEnable(t, f)
	installNativeProviderDeletionHistory(t, f, true)
	f.seedUser(t, "org-test-basic", "credential-outsider")
	registration := providerRequest(t, "https://oidc-credential-retirement.example.com", "oidc-credential-retirement")
	created, err := base.ProviderRegisterOidc(f.ctx, registration)
	if err != nil || created.Provider.Version != 1 || created.Provider.Enabled {
		t.Fatal("register a never-enabled static OIDC provider at its original version", err)
	}
	sibling, err := base.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://oidc-credential-sibling.example.com", "oidc-credential-retirement-sibling"))
	if err != nil {
		t.Fatal("register unrelated installed credential owner", err)
	}
	base, err = base.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	credentials := nativeCredentialService(t, base)
	request := nativeCredentialRequest(t, f, config, created.Provider.ID, 1, 1)
	rotation, err := credentials.ProviderCredentialsRotate(f.ctx, request)
	if err != nil || rotation.Completion.Outcome != identity.CommitOutcomeCommitted || rotation.Version != 2 || !rotation.Active {
		t.Fatal("install the first actual credential at generation one and provider version two", err)
	}
	peer, err := credentials.ProviderCredentialsRotate(f.ctx, nativeCredentialRequest(t, f, config, sibling.Provider.ID, 1, 1))
	if err != nil || peer.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install a real sibling credential that retirement must preserve", err)
	}
	return oidcCredentialRetirementFixture{f: f, base: base, config: config, provider: sso.ProviderID(created.Provider.ID), request: request, rotation: rotation, siblingRotation: peer.Completion.Binding.CommandID}
}

func oidcCredentialRetirementSnapshot(t *testing.T, x oidcCredentialRetirementFixture, excludeInstalled bool) string {
	t.Helper()
	var snapshot string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers u),
 'installed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.credentials c WHERE NOT($2 AND provider_id=$1)),
 'rotation_effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM sso_providers.credential_effects e),
 'rotation_commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE command_id IN ($3,$4)),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`, string(x.provider), excludeInstalled,
		nativeSAMLRetirementIDBytes(t, string(x.rotation.Completion.Binding.CommandID)), nativeSAMLRetirementIDBytes(t, string(x.siblingRotation))).Scan(&snapshot); err != nil {
		t.Fatal("observe installed siblings, immutable original rotation evidence, denial and consumer history", err)
	}
	return snapshot
}

func setOIDCCredentialRetirementHold(t *testing.T, x oidcCredentialRetirementFixture, held bool) {
	t.Helper()
	changed, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=$2,deletion_legal_hold_version=deletion_legal_hold_version+1
 WHERE tenant_id='org-test-basic' AND provider_id=$1`, string(x.provider), held)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("set current hold without changing the provider's native rotation history", err)
	}
}

func TestNativeProviderDeletionOIDCCredentialRetirementPreservesRotationAndRecoversOriginal(t *testing.T) {
	x := newOIDCCredentialRetirementFixture(t)
	f := x.f
	rotation := x.rotation.Completion.Binding.CommandID
	admin := nativeProviderDeletionService(t, x.base, false)
	before := oidcCredentialRetirementSnapshot(t, x, false)
	if result, err := admin.RetireProviderOIDCCredential(f.ctx, x.provider, organization.CascadeID(commandID(t)), 1, rotation, ""); err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil {
		t.Fatal("a live provider without its native deletion tombstone must retain installed custody", err)
	}
	if oidcCredentialRetirementSnapshot(t, x, false) != before {
		t.Fatal("live-provider rejection changed installed credential or original history")
	}
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: 2})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending || deleted.Cascade.Generation != 1 {
		t.Fatal("delete the never-enabled first-credential provider at exact version two", err)
	}
	c := deleted.Cascade
	outsider, err := ssopg.NewProviderService(f.pool, x.config, f.auth("org-test-basic", "credential-outsider"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err = outsider.ForOrganization(x.request.CredentialReference.Context().OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name       string
		service    *ssopg.ProviderService
		cascade    organization.CascadeID
		generation uint64
		rotation   identity.CommandID
	}{
		{"unselected", x.base, c.CascadeID, c.Generation, rotation},
		{"denied-policy", nativeProviderDeletionService(t, x.base, true), c.CascadeID, c.Generation, rotation},
		{"wrong-actor", nativeProviderDeletionService(t, outsider, false), c.CascadeID, c.Generation, rotation},
		{"wrong-cascade", admin, organization.CascadeID(commandID(t)), c.Generation, rotation},
		{"wrong-generation", admin, c.CascadeID, c.Generation + 1, rotation},
		{"other-provider-rotation", admin, c.CascadeID, c.Generation, x.siblingRotation},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			before := oidcCredentialRetirementSnapshot(t, x, false)
			result, err := scenario.service.RetireProviderOIDCCredential(f.ctx, x.provider, scenario.cascade, scenario.generation, scenario.rotation, "")
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil {
				t.Fatal("unselected, denied or foreign retirement disclosed credential erasure", err)
			}
			if oidcCredentialRetirementSnapshot(t, x, false) != before {
				t.Fatal("refused retirement changed installed custody or immutable history")
			}
		})
	}
	setOIDCCredentialRetirementHold(t, x, true)
	before = oidcCredentialRetirementSnapshot(t, x, false)
	held, err := admin.RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, "")
	if err == nil || held.Outcome == identity.CommitOutcomeCommitted || held.Feature != nil {
		t.Fatal("a current legal hold must prevent installed credential erasure", err)
	}
	if oidcCredentialRetirementSnapshot(t, x, false) != before {
		t.Fatal("current-hold rejection changed original custody or frozen deletion facts")
	}
	var failed identity.CommandID
	if held.Binding.CommandID != "" {
		if held.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("a held native attempt must prove noncommit before selecting its successor")
		}
		failed = held.Binding.CommandID
	}
	setOIDCCredentialRetirementHold(t, x, false)
	conserved := oidcCredentialRetirementSnapshot(t, x, true)
	lossPool, fault := providerLossPool(t, f, "DELETE FROM sso_providers.credentials")
	lossy, err := ssopg.NewProviderService(lossPool, x.config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossy, err = lossy.ForOrganization(x.request.CredentialReference.Context().OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := nativeProviderDeletionService(t, lossy, false).RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, failed)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || lost.Outcome != identity.CommitOutcomeUnknown || lost.Binding.CommandID != unknown.CommandID || lost.Feature != nil && lost.Feature.AfterVersion != 0 {
		t.Fatal("lost actual DELETE COMMIT reply must withhold success and retain exact native recovery identity", err)
	}
	var installed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.credentials WHERE tenant_id='org-test-basic' AND provider_id=$1`, string(x.provider)).Scan(&installed); err != nil || installed != 0 || oidcCredentialRetirementSnapshot(t, x, true) != conserved {
		t.Fatal("retirement did not erase exactly installed custody while preserving rotation effects and siblings", err)
	}
	// Recovery must authenticate the original journal; absence above is not
	// accepted as a receipt or as proof of which retirement committed.
	restarted, err := ssopg.NewProviderService(f.pool, x.config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	restarted, err = restarted.ForOrganization(x.request.CredentialReference.Context().OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	restarted = nativeProviderDeletionService(t, restarted, false)
	result, err := restarted.RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, failed)
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != lost.Binding || result.Feature == nil {
		t.Fatal("fresh native service did not recover the original committed credential retirement", err)
	}
	for range 2 {
		replay, err := restarted.RetireProviderOIDCCredential(f.ctx, x.provider, c.CascadeID, c.Generation, rotation, failed)
		if err != nil || !reflect.DeepEqual(replay, result) || oidcCredentialRetirementSnapshot(t, x, true) != conserved {
			t.Fatal("credential absence was substituted for the original native retirement result", err)
		}
	}
	originalRotation, err := nativeCredentialService(t, x.base).ProviderCredentialsRotate(f.ctx, x.request)
	if err != nil || !reflect.DeepEqual(originalRotation, x.rotation) {
		t.Fatal("current authorized native rotation recovery lost its immutable original result after erasure", err)
	}
	var fenced, once bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT NOT p.enabled AND p.protocol='oidc' AND p.metadata_version=3 AND p.deletion_cascade_id=c.cascade_id AND NOT p.deletion_legal_hold AND NOT c.legal_hold AND c.state='pending'
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id WHERE p.provider_id=$1)
 AND (SELECT count(*)=9 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$2),
 (SELECT count(*)=1 FROM audit.identity_command_bindings WHERE command_id=$3)
 AND (SELECT count(*)=1 FROM public.identity_outbox_bindings WHERE command_id=$3)`, string(x.provider), nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), nativeSAMLRetirementIDBytes(t, string(result.Binding.CommandID))).Scan(&fenced, &once); err != nil || !fenced || !once {
		t.Fatal("retirement changed permanent provider denial, pending consumers or duplicated native effects", err)
	}
}

func TestNativeProviderDeletionOIDCCredentialRetirementRejectsFrozenHoldAndReplacementProfile(t *testing.T) {
	for _, scenario := range []string{"frozen-hold", "replacement-profile"} {
		t.Run(scenario, func(t *testing.T) {
			x := newOIDCCredentialRetirementFixture(t)
			version, rotation := uint64(2), x.rotation.Completion.Binding.CommandID
			if scenario == "frozen-hold" {
				setOIDCCredentialRetirementHold(t, x, true)
			} else {
				replacement, err := nativeCredentialService(t, x.base).ProviderCredentialsRotate(x.f.ctx, nativeCredentialRequest(t, x.f, x.config, string(x.provider), 2, 2))
				if err != nil || replacement.Completion.Outcome != identity.CommitOutcomeCommitted || replacement.Version != 3 {
					t.Fatal("construct actual second-generation installed credential outside the supported first-credential profile", err)
				}
				version, rotation = 3, replacement.Completion.Binding.CommandID
			}
			admin := nativeProviderDeletionService(t, x.base, false)
			deleted, err := admin.ProviderDelete(x.f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: version})
			if err != nil || deleted.Cascade.Validate() != nil {
				t.Fatal(err)
			}
			if scenario == "frozen-hold" {
				setOIDCCredentialRetirementHold(t, x, false)
			}
			before := oidcCredentialRetirementSnapshot(t, x, false)
			result, err := admin.RetireProviderOIDCCredential(x.f.ctx, x.provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation, rotation, "")
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.Feature != nil || oidcCredentialRetirementSnapshot(t, x, false) != before {
				t.Fatal("frozen hold or unsupported installed rotation history allowed erasure or partial effects", err)
			}
		})
	}
}
