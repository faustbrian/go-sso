//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Deleting a provider that held real token custody: erasure is refused
// without that exact pending cascade, does nothing under a legal hold, then
// crypto-erases the provider's token set once with the cascade as source,
// keeping linkage; a repeat erases nothing.
func TestNativeDeletedProviderTokenErasure(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deposit real token custody", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal(err)
		}
	}
	tenant, callback := string(x.start.config.TenantID), string(completed.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	var providerID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT provider_id FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback).Scan(&providerID); err != nil {
		t.Fatal(err)
	}
	service := nativeProviderDeletionService(t, x.start.enable.base, false)
	unrelated, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), organization.CascadeID(unrelated), 1); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("erasure ran without an admitted deletion", err)
	}
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: providerID, ExpectedVersion: 3})
	if err != nil || deleted.Cascade.CascadeID == "" {
		t.Fatal("admit the provider deletion", err)
	}
	cascade := deleted.Cascade.CascadeID
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), organization.CascadeID(unrelated), 1); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("erasure accepted another cascade", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	if got, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1); err != nil || !got.Held || got.Erased != 0 {
		t.Fatal("a legal hold did not stop the erasure", got, err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a held provider's token set was erased")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=false,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	got, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1)
	if err != nil || got.Held || got.Erased != 1 {
		t.Fatal("the deleted provider's token set was not erased", got, err)
	}
	after := readProviderTokenRow(t, f, tenant, callback)
	source, _ := base64.RawURLEncoding.DecodeString(string(cascade))
	if after.disposition != "erased" || after.reason != "provider-deleted" || !bytes.Equal(after.source, source) ||
		!bytes.Equal(after.digest, before.digest) || after.user != before.user || after.account != before.account {
		t.Fatal("provider deletion did not crypto-erase with the cascade as source and keep linkage")
	}
	if again, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1); err != nil || again.Erased != 0 {
		t.Fatal("a repeated erasure changed custody", again, err)
	}
}
