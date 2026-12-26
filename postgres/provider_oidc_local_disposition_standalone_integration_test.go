//go:build integration

package postgres_test

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// A host without provider deletion installs the standalone local disposition,
// token erasure accepts it, and user anonymization erases the token set. When
// the host later installs provider deletion, the cascade step adds and
// validates the tombstone's cascade key; on the landed variant it is a no-op.
func TestNativeLocalDispositionStandaloneServesAnonymizationThenDeletion(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deposit real token custody", err)
	}
	var deletionSchema bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('sso_providers.provider_deletion_cascades') IS NOT NULL`).Scan(&deletionSchema); err != nil || deletionSchema {
		t.Fatal("the standalone host must not have the provider-deletion schema", err)
	}
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionStandaloneMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install token erasure on the standalone local disposition", err)
		}
	}
	installSSOAnonymizationHistory(t, f)
	if err := applyProviderMigration(t, f, ssopg.UserAnonymizeSSOAcknowledgementMigrationSource{Schema: "sso_providers", Version: 2104}); err != nil {
		t.Fatal(err)
	}
	tenant, callback := string(x.start.config.TenantID), string(completed.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	scope := seedSSOAnonymizationAdmission(t, f, x.start.config.TenantID, identity.UserID(before.user))
	worker, err := ssopg.NewSSOAnonymization(f.pool, ssoAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := worker.Complete(f.ctx, scope)
	if err != nil || got.State != ssopg.SSOAnonymizationApplied {
		t.Fatal("anonymization did not erase on the standalone local disposition", got.State, err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "erased" || row.ciphertext != nil {
		t.Fatal("the token set was not crypto-erased", row.disposition)
	}
	cascadeKey := func() (present, validated bool) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)=1,coalesce(bool_and(convalidated),false) FROM pg_catalog.pg_constraint
 WHERE conrelid='sso_providers.provider_login_token_sets'::regclass AND conname='provider_login_token_sets_local_disposition_cascade_fk'`).Scan(&present, &validated); err != nil {
			t.Fatal(err)
		}
		return present, validated
	}
	if present, _ := cascadeKey(); present {
		t.Fatal("the standalone variant added the cascade key")
	}
	installNativeProviderDeletionHistory(t, f, true)
	steps, err := (ssopg.ProviderOIDCLocalDispositionCascadeMigrationSource{Version: 2200, ValidationVersion: 2201}).Load(f.ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	for i, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the cascade key forward step", i, err)
		}
		if present, validated := cascadeKey(); !present || validated != (i == 1) {
			t.Fatal("the cascade key must be added NOT VALID, then validated", i, present, validated)
		}
	}
	// Repeating the forward step where the key exists changes nothing.
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("the cascade step did not recognize an existing key", err)
	}
	if present, validated := cascadeKey(); !present || !validated {
		t.Fatal("a repeated cascade step changed the existing key")
	}
}
