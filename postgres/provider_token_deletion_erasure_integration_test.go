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
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), organization.CascadeID(unrelated), 1, ""); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("erasure ran without an admitted deletion", err)
	}
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: providerID, ExpectedVersion: 3})
	if err != nil || deleted.Cascade.CascadeID == "" {
		t.Fatal("admit the provider deletion", err)
	}
	cascade := deleted.Cascade.CascadeID
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), organization.CascadeID(unrelated), 1, ""); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("erasure accepted another cascade", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	if got, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); err != nil || !got.Held || got.Completion != (identity.CommandResult{}) {
		t.Fatal("a legal hold did not stop the erasure", got, err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a held provider's token set was erased")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=false,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	denied := nativeProviderDeletionService(t, x.start.enable.base, true)
	if _, err := denied.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an administrator without delete authority erased tokens", err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a refused administrator changed custody")
	}
	got, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, "")
	if err != nil || got.Held || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Completion.Binding.OperationID != "identity.sso.provider-deletion.erase-tokens" {
		t.Fatal("the deleted provider's token set was not erased by one native command", got.Completion.Outcome, err)
	}
	// The required audit names the administrator from the admitted session.
	var actor, action string
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),min(r.actor_id),min(r.action) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$1 AND r.tenant_id=$2 AND r.outcome=1`, mustDecodeCommandID(t, got.Completion.Binding.CommandID), tenant).Scan(&audits, &actor, &action); err != nil ||
		audits != 1 || actor != string(got.Completion.Binding.ActorID) || actor == "" || action != "identity.sso.provider-deletion.erase-tokens" {
		t.Fatal("the erasure did not record one audit naming its administrator", audits, actor, action, err)
	}
	after := readProviderTokenRow(t, f, tenant, callback)
	source, _ := base64.RawURLEncoding.DecodeString(string(cascade))
	if after.disposition != "erased" || after.reason != "provider-deleted" || !bytes.Equal(after.source, source) ||
		!bytes.Equal(after.digest, before.digest) || after.user != before.user || after.account != before.account {
		t.Fatal("provider deletion did not crypto-erase with the cascade as source and keep linkage")
	}
	again, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, "")
	if err != nil || again.Completion.Binding != got.Completion.Binding || again.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a repeated erasure did not recover the original command", err)
	}
	if final := readProviderTokenRow(t, f, tenant, callback); final.disposition != "erased" || !bytes.Equal(final.digest, before.digest) {
		t.Fatal("a repeated erasure changed custody")
	}
}

func mustDecodeCommandID(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil || len(raw) != 16 {
		t.Fatal("invalid command identity", err)
	}
	return raw
}

// A hold that lands after the pre-check makes the command NotCommitted. A
// plain retry recovers that same refusal; once the hold clears, a successor
// naming the failed command erases and audits once, and a Failed that is not
// a proved NotCommitted is refused.
func TestNativeDeletedProviderTokenErasureSuccessorAfterLateHold(t *testing.T) {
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
	var providerID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT provider_id FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, callback).Scan(&providerID); err != nil {
		t.Fatal(err)
	}
	service := nativeProviderDeletionService(t, x.start.enable.base, false)
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: providerID, ExpectedVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	cascade := deleted.Cascade.CascadeID
	// The hold lands when the erasure's request key is first mapped: after the
	// unlocked pre-check, before the command's locked commit check.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.hold_on_erasure_key() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.route_id='identity.sso.provider-deletion.erase-tokens' THEN
  UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=`+"'"+providerID+"'"+`;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER hold_on_erasure_key AFTER INSERT ON identity.request_key_mappings FOR EACH ROW EXECUTE FUNCTION public.hold_on_erasure_key();`); err != nil {
		t.Fatal(err)
	}
	refused, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, "")
	var notCommitted identity.NotCommittedError
	if !errors.As(err, &notCommitted) || refused.Completion.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("a hold landing before commit did not refuse the erasure", refused.Completion.Outcome, err)
	}
	failed := refused.Completion.Binding.CommandID
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a refused erasure changed custody")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER hold_on_erasure_key ON identity.request_key_mappings; DROP FUNCTION public.hold_on_erasure_key()`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=false,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	if again, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); !errors.As(err, &notCommitted) || again.Completion.Binding.CommandID != failed {
		t.Fatal("a plain retry did not recover the original refusal", err)
	}
	unrelated, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, unrelated); err == nil {
		t.Fatal("a Failed command that never ran was admitted")
	}
	got, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, failed)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Completion.Binding.CommandID == failed {
		t.Fatal("the successor after a proved refusal did not erase", got.Completion.Outcome, err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "erased" || row.reason != "provider-deleted" {
		t.Fatal("the successor did not crypto-erase the token set")
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$1 AND r.outcome=1 AND r.actor_id=$2`, mustDecodeCommandID(t, got.Completion.Binding.CommandID), string(got.Completion.Binding.ActorID)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("the successor erasure did not record its administrator once", err)
	}
	if repeat, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, failed); err != nil || repeat.Completion.Binding != got.Completion.Binding {
		t.Fatal("repeating the successor did not recover it", err)
	}
}

// Deleting an enabled provider leaves its installed credential until the
// credential erasure runs: refused before deletion, nothing under a hold,
// then one audited command removes the envelope and keeps the rotation
// history, independent of the token erasure; a repeat recovers it.
func TestNativeDeletedProviderCredentialErasure(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	installNativeProviderDeletionHistory(t, f, true)
	var providerID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT provider_id FROM sso_providers.credentials WHERE tenant_id=$1`, string(x.start.config.TenantID)).Scan(&providerID); err != nil {
		t.Fatal("read the enabled provider's installed credential", err)
	}
	counts := func() (credentials, effects int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.credentials WHERE provider_id=$1),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE provider_id=$1)`, providerID).Scan(&credentials, &effects); err != nil {
			t.Fatal(err)
		}
		return credentials, effects
	}
	service := nativeProviderDeletionService(t, x.start.enable.base, false)
	unrelated, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.EraseDeletedProviderCredential(f.ctx, sso.ProviderID(providerID), organization.CascadeID(unrelated), 1, ""); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("credential erasure ran without an admitted deletion", err)
	}
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: providerID, ExpectedVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	cascade := deleted.Cascade.CascadeID
	before, effects := counts()
	if before != 1 || effects == 0 {
		t.Fatal("the deleted provider did not retain its installed credential and history", before, effects)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	if got, err := service.EraseDeletedProviderCredential(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); err != nil || !got.Held {
		t.Fatal("a legal hold did not stop the credential erasure", err)
	}
	if after, _ := counts(); after != 1 {
		t.Fatal("a held provider's credential was erased")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=false,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	got, err := service.EraseDeletedProviderCredential(f.ctx, sso.ProviderID(providerID), cascade, 1, "")
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Completion.Binding.OperationID != "identity.sso.provider-deletion.erase-credential" {
		t.Fatal("the deleted provider's credential was not erased by one native command", got.Completion.Outcome, err)
	}
	if after, history := counts(); after != 0 || history != effects {
		t.Fatal("credential erasure did not remove only the installed envelope", after, history)
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$1 AND r.outcome=1 AND r.actor_id=$2 AND r.action='identity.sso.provider-deletion.erase-credential'`,
		mustDecodeCommandID(t, got.Completion.Binding.CommandID), string(got.Completion.Binding.ActorID)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("credential erasure did not record its administrator once", err)
	}
	if repeat, err := service.EraseDeletedProviderCredential(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); err != nil || repeat.Completion.Binding != got.Completion.Binding {
		t.Fatal("a repeated credential erasure did not recover the original command", err)
	}
}

// A deleted, never-enabled OIDC provider keeps its initial credential for
// RetireProviderOIDCCredential and its never-enabled acknowledgement: the
// general credential erasure refuses it and changes nothing.
func TestNativeDeletedProviderCredentialErasureRefusesNeverEnabledOIDC(t *testing.T) {
	x := newOIDCCredentialRetirementFixture(t)
	f := x.f
	service := nativeProviderDeletionService(t, x.base, false)
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(x.provider), ExpectedVersion: 2})
	if err != nil {
		t.Fatal("admit the never-enabled provider's deletion", err)
	}
	var before int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.credentials WHERE provider_id=$1`, string(x.provider)).Scan(&before); err != nil || before != 1 {
		t.Fatal("the never-enabled provider lost its initial credential", err)
	}
	if _, err := service.EraseDeletedProviderCredential(f.ctx, x.provider, deleted.Cascade.CascadeID, 1, ""); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("the general erasure accepted a never-enabled OIDC credential", err)
	}
	var after, commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.credentials WHERE provider_id=$1),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider-deletion.erase-credential')`, string(x.provider)).Scan(&after, &commands); err != nil || after != 1 || commands != 0 {
		t.Fatal("a refused erasure changed custody or recorded a command", after, commands, err)
	}
}
