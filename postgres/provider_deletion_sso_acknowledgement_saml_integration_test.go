//go:build integration

package postgres_test

import (
	"slices"
	"testing"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

// A real SAML provider deletion completes: one provider holds logout subject
// custody, a settled outbound logout request and an unstarted IdP
// confirmation; each keeps the sso consumer pending until its own
// retirement runs, and after all three the acknowledgement is applied.
func TestNativeProviderDeletionSSOAcknowledgementForSAMLProvider(t *testing.T) {
	x := newNativeSAMLRequestRetirementFixture(t, 0)
	f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
	ctx := f.ctx
	if settled, err := x.service.SettleResponse(ctx, x.response); err != nil || settled.Outcome != ssopg.SAMLLogoutResponseProviderFailure {
		t.Fatal("settle the original outbound logout request", err)
	}
	idpFixture := newNativeSAMLIDPAdmissionFixtureOn(t, x.callback.start.start.enable, profile, saml.ValidateSPSigningCredential)
	linkSAMLIDPRecipient(t, idpFixture)
	installNativeSAMLIDPConfirmationStorage(t, idpFixture, true)
	idp := prepareNativeSAMLIDPConfirmation(t, idpFixture)

	installNativeProviderDeletionHistory(t, f, false)
	admin := nativeProviderDeletionService(t, x.callback.start.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("delete the SAML provider holding all three custody kinds", err)
	}
	cascade := deleted.Cascade.CascadeID
	installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationRetirementMigrationSource{Version: 826, ValidationVersion: 827})
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 828, ValidationVersion: 829})
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 830, ValidationVersion: 831})
	installSSOSubjectRetirementBasis(t, f, "organization_sessions", 832)
	installSSOOIDCAcknowledgementSchema(t, oidcCredentialRetirementFixture{f: f})
	ackAdmin := selectSSOOIDCAcknowledgement(t, admin)
	erasure, err := ackAdmin.EraseDeletedProviderCredential(ctx, profile.ProviderID, cascade, 1, "")
	if err != nil {
		t.Fatal("erase the deleted SAML provider's credential", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.provider_deletion_cascades SET requested_at=requested_at-interval '11 minutes',deadline=deadline-interval '11 minutes' WHERE cascade_id=$1`,
		nativeSAMLRetirementIDBytes(t, string(cascade))); err != nil {
		t.Fatal(err)
	}
	pending := func(want ...string) {
		t.Helper()
		got, err := withFixtureSSOCustody(t, ackAdmin, f.pool).ApplyProviderDeletionSSOAcknowledgement(ctx, profile.ProviderID, cascade, 1, erasure.Completion.Binding.CommandID, "")
		if err != nil || !slices.Equal(got.Pending, want) || got.Acknowledgement.Valid() {
			t.Fatal("the sso consumer pending list differs", want, got.Pending, err)
		}
	}
	pending("saml-idp-confirmation", "saml-logout-request", "saml-logout-subject")

	retirementArrival, err := idp.arrival.WithConfirmationRetirement(kernel.CommandQueryPolicy{
		Clock: clock.System{}, PolicyVersion: 1, Authorization: idpFixtureQueryPolicy{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := any(admin).(unstartedSAMLIDPConfirmationRetirer).RetireUnstartedSAMLIDPConfirmation(ctx, retirementArrival, profile.ProviderID, cascade, idp.pending.CommandID); err != nil {
		t.Fatal("retire the unstarted IdP confirmation", err)
	}
	pending("saml-logout-request", "saml-logout-subject")
	if err := any(admin).(settledSAMLLogoutRequestRetirer).RetireSettledSAMLLogoutRequest(ctx, x.service, profile.ProviderID, cascade, x.started.Completion.Binding.CommandID); err != nil {
		t.Fatal("retire the settled outbound logout request", err)
	}
	pending("saml-logout-subject")
	if err := any(admin).(deletedProviderSAMLLogoutSubjectRetirer).RetireSAMLLogoutSubject(ctx, profile.ProviderID, cascade, x.issuance, x.started.Completion.Binding.CommandID); err != nil {
		t.Fatal("retire the logged-out SAML subject", err)
	}

	applied, err := withFixtureSSOCustody(t, ackAdmin, f.pool).ApplyProviderDeletionSSOAcknowledgement(ctx, profile.ProviderID, cascade, 1, erasure.Completion.Binding.CommandID, "")
	if err != nil || len(applied.Pending) != 0 || applied.Completion.Outcome != identity.CommitOutcomeCommitted ||
		!applied.Acknowledgement.Valid() || applied.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the drained SAML provider's sso consumer was not applied", applied.Pending, err)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.state FROM sso_providers.provider_deletion_consumers u
 WHERE u.cascade_id=$1 AND u.consumer_id='sso'`, nativeSAMLRetirementIDBytes(t, string(cascade))).Scan(&state); err != nil || state != "applied" {
		t.Fatal("the sso consumer row is not applied", state, err)
	}
}
