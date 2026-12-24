//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// An enabled provider with real login and token custody is deleted. The sso
// acknowledgement stays pending, naming what remains, until the token and
// credential erasures run and the logout expiry bound passes; then one
// audited command proves the drain under its locks and records the applied
// acknowledgement once. A foreign credential erasure is refused.
func TestNativeProviderDeletionSSOAcknowledgementForEnabledProvider(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deposit real token custody", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	installSSOOIDCAcknowledgementSchema(t, oidcCredentialRetirementFixture{f: f})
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
	service := selectSSOOIDCAcknowledgement(t, nativeProviderDeletionService(t, x.start.enable.base, false))
	deleted, err := service.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: providerID, ExpectedVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	cascade := deleted.Cascade.CascadeID
	placeholder, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	pending, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, placeholder, "")
	if err != nil || pending.Completion != (identity.CommandResult{}) ||
		!reflect.DeepEqual(pending.Pending, []string{"logout-in-flight", "token-custody", "credential"}) {
		t.Fatal("the undrained provider was not reported pending with its remaining custody", pending.Pending, err)
	}
	if _, err := service.EraseDeletedProviderTokens(f.ctx, sso.ProviderID(providerID), cascade, 1, ""); err != nil {
		t.Fatal(err)
	}
	erasure, err := service.EraseDeletedProviderCredential(f.ctx, sso.ProviderID(providerID), cascade, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if still, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, ""); err != nil ||
		!reflect.DeepEqual(still.Pending, []string{"logout-in-flight"}) {
		t.Fatal("the logout expiry bound did not keep the consumer pending", still.Pending, err)
	}
	// Move the cascade's admission 11 minutes into the past: every logout of
	// the provider started before deletion has now expired.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.provider_deletion_cascades SET requested_at=requested_at-interval '11 minutes',deadline=deadline-interval '11 minutes' WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64')`, string(cascade)); err != nil {
		t.Fatal("age the fixture's cascade", err)
	}
	if _, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, placeholder, ""); err == nil {
		t.Fatal("an unrelated command was accepted as the credential erasure")
	}
	// A logout window that reopens after the pre-check, before the locked
	// proof, makes the command NotCommitted rather than a partial applied.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.reopen_logout_window() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.route_id='identity.sso.provider-deletion.acknowledge-sso' THEN
  UPDATE sso_providers.provider_deletion_cascades SET requested_at=clock_timestamp(),deadline=clock_timestamp()+interval '2 hours';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reopen_logout_window AFTER INSERT ON identity.request_key_mappings FOR EACH ROW EXECUTE FUNCTION public.reopen_logout_window();`); err != nil {
		t.Fatal(err)
	}
	raced, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, "")
	var notCommitted identity.NotCommittedError
	if !errors.As(err, &notCommitted) || raced.Acknowledgement.Valid() {
		t.Fatal("a drain item reappearing before the locked proof did not refuse the acknowledgement", err)
	}
	var stillPending string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM sso_providers.provider_deletion_consumers WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND consumer_id='sso'`, string(cascade)).Scan(&stillPending); err != nil || stillPending != "pending" {
		t.Fatal("a refused acknowledgement changed the consumer row", stillPending, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER reopen_logout_window ON identity.request_key_mappings; DROP FUNCTION public.reopen_logout_window()`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.provider_deletion_cascades SET requested_at=requested_at-interval '11 minutes',deadline=deadline-interval '11 minutes' WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64')`, string(cascade)); err != nil {
		t.Fatal(err)
	}
	// A declaration that leaves out an installed table fails closed even
	// when readiness was never called, and records nothing.
	installed, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil || !installed.TokenVault {
		t.Fatal("the fixture must install the token vault", err)
	}
	undeclared := installed
	undeclared.TokenVault, undeclared.GrantFences, undeclared.GrantRefreshReceipts, undeclared.GrantRevocationReceipts = false, false, false, false
	mismatched, err := service.WithProviderDeletionSSOCustody(undeclared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mismatched.ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, raced.Completion.Binding.CommandID); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("an undeclared installed table did not fail closed", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM sso_providers.provider_deletion_consumers WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND consumer_id='sso'`, string(cascade)).Scan(&stillPending); err != nil || stillPending != "pending" {
		t.Fatal("a mismatched declaration changed the consumer row", stillPending, err)
	}
	got, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, raced.Completion.Binding.CommandID)
	if err != nil || len(got.Pending) != 0 || got.Completion.Outcome != identity.CommitOutcomeCommitted || !got.Acknowledgement.Valid() {
		t.Fatal("the drained provider's sso consumer was not acknowledged", got.Pending, err)
	}
	r := got.Acknowledgement.Record()
	if r.ConsumerID != "sso" || r.Status != identity.LifecycleAcknowledgementApplied || string(r.CascadeID) != string(cascade) {
		t.Fatal("the acknowledgement bound another consumer, status or cascade")
	}
	var state string
	var retirement []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,sso_ack_retirement_command_id FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND consumer_id='sso'`, string(cascade)).Scan(&state, &retirement); err != nil ||
		state != "applied" || string(retirement) != string(mustDecodeCommandID(t, erasure.Completion.Binding.CommandID)) {
		t.Fatal("the sso consumer row was not applied with its credential erasure", state, err)
	}
	var audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
 WHERE b.command_id=$1 AND r.outcome=1 AND r.action='identity.sso.provider-deletion.acknowledge-sso' AND r.actor_id=$2`,
		mustDecodeCommandID(t, got.Completion.Binding.CommandID), string(got.Completion.Binding.ActorID)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("the acknowledgement command did not record its administrator once", err)
	}
	repeat, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, raced.Completion.Binding.CommandID)
	if err != nil || repeat.Completion != (identity.CommandResult{}) || repeat.Acknowledgement.Record() != r {
		t.Fatal("a repeat did not return the recorded acknowledgement without a new command", err)
	}
	// A hold placed after the acknowledgement does not hide it.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=deletion_legal_hold_version+1 WHERE provider_id=$1`, providerID); err != nil {
		t.Fatal(err)
	}
	if held, err := withFixtureSSOCustody(t, service, f.pool).ApplyProviderDeletionSSOAcknowledgement(f.ctx, sso.ProviderID(providerID), cascade, 1, erasure.Completion.Binding.CommandID, ""); err != nil || held.Held || held.Acknowledgement.Record() != r {
		t.Fatal("a later hold replaced the recorded acknowledgement", err)
	}
}

// withFixtureSSOCustody composes exactly the custody this fixture installed
// and proves the readiness check accepts it.
func withFixtureSSOCustody(t *testing.T, s *ssopg.ProviderService, pool *database.Pool) *ssopg.ProviderService {
	t.Helper()
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(t.Context(), pool)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := s.WithProviderDeletionSSOCustody(custody)
	if err != nil {
		t.Fatal("compose the fixture's sso custody", err)
	}
	if err := selected.CheckProviderDeletionSSOCustodyReadiness(t.Context()); err != nil {
		t.Fatal("the fixture's sso custody is not ready", custody, err)
	}
	return selected
}

// installSSOSubjectRetirementBasis installs, after the subject retirement
// migration, the retirement basis steps at version and version+1 and the
// session owner's final-revocation trigger at version+2, which composed
// subject custody requires.
func installSSOSubjectRetirementBasis(t *testing.T, f *orgFixture, sessionSchema string, version migrations.Version) {
	t.Helper()
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementBasisMigrationSource{Version: version, ValidationVersion: version + 1})
	installSAMLIDPStorage(t, f, sessionpg.SessionRevocationFinalMigrationSource{Schema: sessionSchema, Version: version + 2})
}

// withFixtureSSOCustodyUnchecked composes the fixture's custody without
// calling readiness, for rows that prove readiness refuses.
func withFixtureSSOCustodyUnchecked(t *testing.T, s *ssopg.ProviderService, pool *database.Pool) *ssopg.ProviderService {
	t.Helper()
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(t.Context(), pool)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := s.WithProviderDeletionSSOCustody(custody)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}
