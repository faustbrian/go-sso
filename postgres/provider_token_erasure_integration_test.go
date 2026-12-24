//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func applyProviderMigration(t *testing.T, f *orgFixture, source migrations.Source) error {
	t.Helper()
	steps, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(f.ctx)
			return err
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

type providerTokenRow struct {
	disposition, reason                string
	ciphertext, digest, source, origin []byte
	user, account, subject             string
	erased                             bool
}

func readProviderTokenRow(t *testing.T, f *orgFixture, tenant, callback string) providerTokenRow {
	t.Helper()
	var r providerTokenRow
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition,coalesce(erasure_reason,''),token_ciphertext,
 coalesce(erasure_ciphertext_digest,sha256(token_ciphertext)),erasure_source,origin_command_id,user_id,account_id,subject,erasure_at IS NOT NULL
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback).
		Scan(&r.disposition, &r.reason, &r.ciphertext, &r.digest, &r.source, &r.origin, &r.user, &r.account, &r.subject, &r.erased); err != nil {
		t.Fatal("read token custody", err)
	}
	return r
}

// The introducing step refuses to run before the local-disposition history;
// afterwards each scope erases the real retained OIDC deposit once, keeps its
// row and linkage, records reason, source and the erased digest, and the
// tombstone refuses every further change.
func TestNativeProviderTokenErasureKeepsLinkageAndIsTerminal(t *testing.T) {
	for _, scope := range []string{"user", "account", "provider"} {
		t.Run(scope, func(t *testing.T) {
			x := newNativeCallbackJourneyFixture(t, "linked-member")
			f := x.start.enable.f
			completed, err := x.completion.SigninCallback(f.ctx, x.request)
			if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("actual native callback did not deposit retained token custody", err)
			}
			installNativeProviderDeletionHistory(t, f, true)
			erasure := ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003}
			var guard *pgconn.PgError
			if err := applyProviderMigration(t, f, erasure); !errors.As(err, &guard) || guard.Code != "P0001" {
				t.Fatal("the erasure expansion ran before the local-disposition history", err)
			}
			if err := applyProviderMigration(t, f, ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001}); err != nil {
				t.Fatal(err)
			}
			if err := applyProviderMigration(t, f, erasure); err != nil {
				t.Fatal("install and validate erasure over retained custody", err)
			}
			tenant, callback := string(x.start.config.TenantID), string(completed.Completion.Binding.CommandID)
			before := readProviderTokenRow(t, f, tenant, callback)
			if before.disposition != "retained" || len(before.ciphertext) == 0 || before.erased {
				t.Fatal("expansion changed retained custody")
			}
			var organizationID, providerID string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT organization_id,provider_id FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback).Scan(&organizationID, &providerID); err != nil {
				t.Fatal(err)
			}
			source := bytes.Repeat([]byte{0x7e}, 16)
			user, account, org, provider := identity.UserID(before.user), "", "", ""
			reason := "user-anonymized"
			switch scope {
			case "account":
				account, reason = before.account, "unlinked"
			case "provider":
				user, org, provider, reason = "", organizationID, providerID, "provider-deleted"
			}
			erase := func() int64 {
				t.Helper()
				n, err := ssopg.EraseProviderTokenSetsForTest(f.ctx, f.pool, reason, source, x.start.config.TenantID, user, account, org, provider)
				if err != nil {
					t.Fatal("erase retained custody", err)
				}
				return n
			}
			if n := erase(); n != 1 {
				t.Fatal("erasure did not select exactly the retained deposit", n)
			}
			after := readProviderTokenRow(t, f, tenant, callback)
			if after.disposition != "erased" || after.ciphertext != nil || !bytes.Equal(after.digest, before.digest) || after.reason != reason ||
				!bytes.Equal(after.source, source) || !after.erased || after.user != before.user || after.account != before.account ||
				after.subject != before.subject || !bytes.Equal(after.origin, before.origin) {
				t.Fatal("erasure lost linkage or its digest, reason, source or time")
			}
			if n := erase(); n != 0 {
				t.Fatal("a repeated erasure changed an erased row", n)
			}
			for name, statement := range map[string]string{
				"rewrite-reason":   `UPDATE sso_providers.provider_login_token_sets SET erasure_reason=CASE WHEN erasure_reason='unlinked' THEN 'provider-deleted' ELSE 'unlinked' END WHERE tenant_id=$1 AND callback_command_id=$2`,
				"restore-cipher":   `UPDATE sso_providers.provider_login_token_sets SET token_ciphertext='\x01',local_disposition='retained' WHERE tenant_id=$1 AND callback_command_id=$2`,
				"delete-tombstone": `DELETE FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
			} {
				if _, err := f.pool.Raw().Exec(f.ctx, statement, tenant, callback); err == nil {
					t.Fatal("an erased tombstone accepted a change", name)
				}
			}
			if final := readProviderTokenRow(t, f, tenant, callback); final.disposition != "erased" || !bytes.Equal(final.digest, before.digest) {
				t.Fatal("a refused change altered the tombstone")
			}
		})
	}
}

// A direct UPDATE cannot fabricate an erasure: a missing or wrong digest, an
// unknown reason or a changed linkage column is refused, and the deposit
// stays retained.
func TestNativeProviderTokenErasureRefusesFabricatedTombstones(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(err)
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
	const prefix = `UPDATE sso_providers.provider_login_token_sets SET local_disposition='erased',token_ciphertext=NULL,erasure_source='\x00112233445566778899aabbccddeeff',erasure_at=clock_timestamp()`
	for name, set := range map[string]string{
		"no-digest":      `,erasure_reason='unlinked'`,
		"wrong-digest":   `,erasure_reason='unlinked',erasure_ciphertext_digest=sha256('\x00'::bytea)`,
		"unknown-reason": `,erasure_reason='expired',erasure_ciphertext_digest=sha256(token_ciphertext)`,
		"moved-linkage":  `,erasure_reason='unlinked',erasure_ciphertext_digest=sha256(token_ciphertext),subject=subject||'-moved'`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, prefix+set+` WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback); err == nil {
			t.Fatal("a fabricated erasure was accepted", name)
		}
	}
	// The replaced trigger keeps the original local-disposition refusals.
	for name, statement := range map[string]string{
		"erase-without-proof":   `UPDATE sso_providers.provider_login_token_sets SET token_ciphertext=NULL WHERE tenant_id=$1 AND callback_command_id=$2`,
		"delete-custody-row":    `DELETE FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
		"erased-local-no-proof": `UPDATE sso_providers.provider_login_token_sets SET local_disposition='erased-local',token_ciphertext=NULL WHERE tenant_id=$1 AND callback_command_id=$2`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, tenant, callback); err == nil {
			t.Fatal("a local-disposition refusal no longer holds", name)
		}
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" || len(row.ciphertext) == 0 {
		t.Fatal("a refused fabrication changed retained custody")
	}
}

// OAuth 2.0 grants erase the same way, and the grant fence and revocation
// histories install after the erasure without disturbing the tombstone.
func TestNativeProviderTokenErasureCoversOAuth2Grants(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "restorable-vault-revoke")
	f := x.start.enable.f
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise OAuth 2.0 grant", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal(err)
		}
	}
	tenant, callback := string(x.start.config.TenantID), string(login.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	n, err := ssopg.EraseProviderTokenSetsForTest(f.ctx, f.pool, "user-anonymized", bytes.Repeat([]byte{0x5c}, 16), x.start.config.TenantID, identity.UserID(before.user), "", "", "")
	if err != nil || n != 1 {
		t.Fatal("the OAuth 2.0 grant was not erased", n, err)
	}
	for _, source := range []migrations.Source{ssopg.ProviderGrantFenceMigrationSource{Version: 2004}, ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 2005}} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("a later grant history refused an erased grant", err)
		}
	}
	if after := readProviderTokenRow(t, f, tenant, callback); after.disposition != "erased" || after.ciphertext != nil || !bytes.Equal(after.digest, before.digest) || after.account != before.account {
		t.Fatal("the OAuth 2.0 tombstone lost its digest or linkage")
	}
}
