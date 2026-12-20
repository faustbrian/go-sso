//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

// Both plans come from actual completed native callbacks. Native plan
// immutability refuses substitution before the public disposition can run;
// this storage assertion does not claim to isolate the Work grant comparison.
func TestNativeOIDCLocalDispositionPreservesImmutableNativeCallbackGrantPlan(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixture(t)
	f := x.x.start.enable.f
	tenant := string(x.x.start.config.TenantID)
	callback := nativeSAMLRetirementIDBytes(t, string(x.request.Callback))
	sibling := nativeSAMLRetirementIDBytes(t, string(x.sibling))
	var original, other []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.command_plan,b.command_plan
 FROM identity.commands a JOIN identity.commands b ON b.tenant_id=a.tenant_id
 WHERE a.tenant_id=$1 AND a.command_id=$2 AND b.command_id=$3
 AND a.purpose='identity.sso.oidc-callback' AND b.purpose=a.purpose
 AND a.state='committed' AND b.state='committed'`, tenant, callback, sibling).
		Scan(&original, &other); err != nil || len(original) == 0 || len(other) == 0 || bytes.Equal(original, other) {
		t.Fatal("retain both genuine frozen callback declarations without disclosing them", err)
	}
	defer clear(original)
	defer clear(other)
	var ciphertextDigest []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sha256(token_ciphertext)
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
		tenant, string(x.request.Callback)).Scan(&ciphertextDigest); err != nil || len(ciphertextDigest) != 32 {
		t.Fatal("retain only the selected ciphertext commitment", err)
	}
	defer clear(ciphertextDigest)
	_, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET command_plan=$3
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.sso.oidc-callback'`, tenant, callback, other)
	var storageRefusal *pgconn.PgError
	if !errors.As(err, &storageRefusal) || storageRefusal.Code != "23514" || storageRefusal.Message != "identity command plan immutable" {
		t.Fatal("the native immutable-plan guard must reject a genuine sibling declaration")
	}
	var retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition='retained' AND sha256(token_ciphertext)=$3
 AND local_disposition_command_id IS NULL FROM sso_providers.provider_login_token_sets
	WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, string(x.request.Callback), ciphertextDigest).Scan(&retained); err != nil || !retained || x.snapshot(t) != x.preserved || x.x.posts.Load() != 2 {
		t.Fatal("substituted-grant refusal changed native deposit custody or another grant", err)
	}
	var unchangedPlan bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_plan=$3 FROM identity.commands
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.sso.oidc-callback'`,
		tenant, callback, original).Scan(&unchangedPlan); err != nil || !unchangedPlan {
		t.Fatal("refused substitution must leave the exact original declaration intact", err)
	}
	committed, err := x.service(t).Erase(f.ctx, x.request)
	if err != nil {
		t.Fatal("dispose authentic original custody after the storage invariant held", err)
	}
	x.assertCommitted(t, committed)
}

// Rotation is a normal typed selector, unlike the private grant plan. Use a
// genuinely admitted second provider's rotation to exercise wrong historical
// provider linkage without changing either immutable receipt or native grant.
func TestNativeOIDCLocalDispositionRefusesRealForeignProviderRotation(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixture(t)
	f := x.x.start.enable.f
	request := providerRequest(t, "https://custody-scope-peer.example.test", "custody-scope-peer")
	request.Domains = []string{"custody-scope-peer.example.com"}
	peer, err := x.x.start.enable.base.ProviderRegisterOidc(f.ctx, request)
	if err != nil || peer.Completion.Outcome != identity.CommitOutcomeCommitted || peer.Provider.ID == string(x.request.ProviderID) {
		t.Fatal("register a real independent disabled OIDC provider", err)
	}
	base, err := x.x.start.enable.base.ForOrganization(request.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := nativeCredentialService(t, base).ProviderCredentialsRotate(f.ctx,
		nativeCredentialRequestForTenant(t, f, x.x.start.config.TenantID, x.x.start.enable.config, peer.Provider.ID, 1, 1))
	if err != nil || rotation.Completion.Outcome != identity.CommitOutcomeCommitted || rotation.Completion.Binding.CommandID == x.request.Rotation {
		t.Fatal("rotate the independent provider through its authentic native owner", err)
	}
	x.preserved = x.snapshot(t)
	var ciphertextDigest []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sha256(token_ciphertext)
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
		string(x.x.start.config.TenantID), string(x.request.Callback)).Scan(&ciphertextDigest); err != nil || len(ciphertextDigest) != 32 {
		t.Fatal("retain only the selected ciphertext commitment", err)
	}
	defer clear(ciphertextDigest)
	wrong := x.request
	wrong.Rotation = rotation.Completion.Binding.CommandID
	refused, err := x.service(t).Erase(f.ctx, wrong)
	if err == nil || refused.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a real foreign provider rotation must not authorize this provider's local custody")
	}
	var retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition='retained' AND sha256(token_ciphertext)=$3
 AND local_disposition_command_id IS NULL FROM sso_providers.provider_login_token_sets
 WHERE tenant_id=$1 AND callback_command_id=$2`, string(x.x.start.config.TenantID), string(x.request.Callback), ciphertextDigest).
		Scan(&retained); err != nil || !retained || x.snapshot(t) != x.preserved || x.x.posts.Load() != 2 {
		t.Fatal("wrong native original linkage changed either provider's retained custody", err)
	}
	committed, err := x.service(t).Erase(f.ctx, x.request)
	if err != nil {
		t.Fatal("the authentic original lineage must remain usable after the foreign selection was refused", err)
	}
	x.assertCommitted(t, committed)
}
