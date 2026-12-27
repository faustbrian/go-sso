//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func installSSOOrganizationDeletionHistory(t *testing.T, f *orgFixture) {
	t.Helper()
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionStandaloneMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
		ssopg.SSOOrganizationDeletionTokenErasureMigrationSource{Version: 2004, ValidationVersion: 2005},
		ssopg.SSOOrganizationDeletionAcknowledgementMigrationSource{Schema: "sso_providers", Version: 2006},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install the sso organization deletion history", err)
		}
	}
}

// installSSOOrganizationDeletionForFixture installs the token erasure
// history when the fixture has the token vault, and the acknowledgement table.
func installSSOOrganizationDeletionForFixture(t *testing.T, f *orgFixture) {
	t.Helper()
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil {
		t.Fatal(err)
	}
	if custody.TokenVault {
		installSSOOrganizationDeletionHistory(t, f)
		return
	}
	if err := applyProviderMigration(t, f, ssopg.SSOOrganizationDeletionAcknowledgementMigrationSource{Schema: "sso_providers", Version: 2006}); err != nil {
		t.Fatal(err)
	}
}

// installSSOOrganizationDeletionGrantLifecycle installs the grant fence and
// revocation receipts that a provider opted into revocation requires.
func installSSOOrganizationDeletionGrantLifecycle(t *testing.T, f *orgFixture) {
	t.Helper()
	for _, source := range []migrations.Source{
		ssopg.ProviderGrantFenceMigrationSource{Version: 2020},
		ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 2021},
		ssopg.SSOOrganizationDeletionGrantRevocationMigrationSource{Version: 2022, ValidationVersion: 2023},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install the grant lifecycle", err)
		}
	}
}

func ssoOrganizationDeletionService(t *testing.T, f *orgFixture, revocable ...ssopg.ProviderGrantRevocationEndpoint) *ssopg.SSOOrganizationDeletion {
	t.Helper()
	return ssoOrganizationDeletionServiceWith(t, f, "", revocable...)
}

// ssoOrganizationDeletionServiceWith names the session schema, which composed
// SAML logout subjects require.
func ssoOrganizationDeletionServiceWith(t *testing.T, f *orgFixture, sessionSchema string, revocable ...ssopg.ProviderGrantRevocationEndpoint) *ssopg.SSOOrganizationDeletion {
	t.Helper()
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(9, [32]byte{0x6d})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssopg.NewSSOOrganizationDeletion(ssopg.SSOOrganizationDeletionConfig{Custody: custody, ProviderCredentials: true, Schema: "sso_providers",
		SessionSchema: sessionSchema, RevocableProviders: revocable, CurrentKeyVersion: 9, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{9: key},
		MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckReadiness(f.ctx, f.pool.Raw()); err != nil {
		t.Fatal("the fixture's sso organization deletion is not ready", custody, err)
	}
	return s
}

func ssoOrganizationDeletionScope(t *testing.T, tenant identity.TenantID, organization string) ssopg.SSOOrganizationDeletionScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	event, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.SSOOrganizationDeletionScope{TenantID: tenant, OrganizationID: organization, CascadeID: cascade, Generation: 1,
		EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: string(event)}
}

func settleSSOOrganizationDeletion(t *testing.T, f *orgFixture, s *ssopg.SSOOrganizationDeletion, scope ssopg.SSOOrganizationDeletionScope) ssopg.SSOOrganizationDeletionResult {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	got, err := s.Settle(f.ctx, tx, scope)
	if err != nil {
		t.Fatal("settle the sso organization deletion", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return got
}

// An OIDC token set, which revocation cannot send, is erased even at a
// provider opted into revocation: the credential is deleted in the caller's
// transaction and the unrevoked remote grant recorded as limited. OAuth2
// grants kept for revocation are covered by the revocation rows.
// A foreign organization's deletion touches nothing; repeats and status
// return the original acknowledgement.
func TestNativeSSOOrganizationDeletionErasesAndAcknowledges(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deposit real token custody", err)
	}
	installSSOOrganizationDeletionHistory(t, f)
	installSSOOrganizationDeletionGrantLifecycle(t, f)
	tenant, organization := x.start.config.TenantID, string(x.start.enable.proof.OrganizationID)
	callback := string(completed.Completion.Binding.CommandID)
	credentials := func() (count int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), organization).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if credentials() == 0 || readProviderTokenRow(t, f, string(tenant), callback).disposition != "retained" {
		t.Fatal("the fixture holds no enabled credential and retained token set")
	}

	foreign := ssoOrganizationDeletionScope(t, tenant, "foreign-organization")
	if got := settleSSOOrganizationDeletion(t, f, ssoOrganizationDeletionService(t, f), foreign); len(got.Pending) != 0 ||
		got.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("an organization without sso custody did not acknowledge applied", got.Pending)
	}
	if credentials() == 0 || readProviderTokenRow(t, f, string(tenant), callback).disposition != "retained" {
		t.Fatal("a foreign organization's deletion erased this organization's custody")
	}

	scope := ssoOrganizationDeletionScope(t, tenant, organization)
	provider := string(x.started.ProviderID)
	revocable := ssoOrganizationDeletionService(t, f, ssopg.ProviderGrantRevocationEndpoint{
		OrganizationID: x.start.enable.proof.OrganizationID, ProviderID: sso.ProviderID(provider), URL: "https://idp.invalid/revoke"})
	// Revocation sends only OAuth2 grants; an OIDC token set at a provider
	// opted into revocation can never be revoked, so it is erased at once
	// instead of keeping the deletion pending forever.
	service := revocable
	settled := settleSSOOrganizationDeletion(t, f, service, scope)
	cascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if row := readProviderTokenRow(t, f, string(tenant), callback); row.disposition != "erased" || row.ciphertext != nil ||
		row.reason != "organization-deleted" || !bytes.Equal(row.source, cascade) {
		t.Fatal("a token set at a provider without revocation was not erased for this deletion", row.disposition, row.reason)
	}
	if credentials() != 0 {
		t.Fatal("the credential of a provider without revocation was kept")
	}
	record := settled.Acknowledgement.Record()
	if len(settled.Pending) != 0 || record.Status != identity.LifecycleAcknowledgementLimited ||
		record.LimitationCode != identity.LifecycleLimitationExternalOperationUnsupported || record.ConsumerID != "sso" ||
		record.CascadeID != scope.CascadeID || record.EventID != scope.EventID || record.EventProfile != scope.EventProfile ||
		record.ContractVersion != 1 || record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.EvidenceKeyVersion != 9 {
		t.Fatal("the unrevoked remote grant was not recorded as an unsupported external operation", settled.Pending, record)
	}
	if again := settleSSOOrganizationDeletion(t, f, service, scope); len(again.Pending) != 0 || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated settlement did not return the original acknowledgement")
	}
	if status, err := service.Status(f.ctx, f.pool.Raw(), scope); err != nil || status.Record() != record {
		t.Fatal("status did not return the original acknowledgement", err)
	}
}

// An open login transaction keeps the deletion pending: its retirement needs
// the callback proof. The local erasure still commits.
func TestNativeSSOOrganizationDeletionPendsOnOpenLogin(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	installSSOOrganizationDeletionHistory(t, f)
	tenant, organization := x.start.config.TenantID, string(x.start.enable.proof.OrganizationID)
	var open int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.login_transactions WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL`,
		string(tenant), organization).Scan(&open); err != nil || open == 0 {
		t.Fatal("the fixture holds no open login transaction", err)
	}
	scope := ssoOrganizationDeletionScope(t, tenant, organization)
	got := settleSSOOrganizationDeletion(t, f, ssoOrganizationDeletionService(t, f), scope)
	if !slices.Contains(got.Pending, ssopg.SSOOrganizationDeletionPendingLogin) || got.Acknowledgement.Valid() {
		t.Fatal("an open login did not keep the deletion pending", got.Pending)
	}
	var credentials int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), organization).Scan(&credentials); err != nil || credentials != 0 {
		t.Fatal("a pending settlement did not commit the credential deletion", err)
	}
	// Once the login expires its callback can no longer complete it, so the
	// next settlement retires it in place and acknowledges.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.login_transactions
 SET issued_at=issued_at-interval '1 hour',expires_at=expires_at-interval '1 hour'
 WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL`, string(tenant), organization); err != nil {
		t.Fatal("expire the open login", err)
	}
	settled := settleSSOOrganizationDeletion(t, f, ssoOrganizationDeletionService(t, f), scope)
	if slices.Contains(settled.Pending, ssopg.SSOOrganizationDeletionPendingLogin) {
		t.Fatal("an expired login kept the deletion pending", settled.Pending)
	}
	cascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	var retired int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.login_transactions
 WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NOT NULL AND verifier_envelope IS NULL
 AND binding_envelope=convert_to('sso-organization-deleted-v1:','UTF8')||$3::bytea`, string(tenant), organization, cascade).Scan(&retired); err != nil || retired != open {
		t.Fatal("the expired login was not retired for this deletion", err, retired, open)
	}
}

// Composition decides the custody: a declaration that disagrees with the
// deployment is refused at readiness and in Settle.
func TestNativeSSOOrganizationDeletionRefusesMismatchedComposition(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	installSSOOrganizationDeletionHistory(t, f)
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(9, [32]byte{0x6d})
	if err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]ssopg.SSOOrganizationDeletionConfig{
		"domain challenges absent": {Custody: custody, ProviderCredentials: true, DomainChallenges: true},
		"token vault undeclared": {Custody: func() ssopg.ProviderDeletionSSOCustody {
			c := custody
			c.TokenVault, c.GrantFences, c.GrantRefreshReceipts, c.GrantRevocationReceipts = false, false, false, false
			return c
		}()},
		"acknowledgements absent": {Custody: custody, Schema: "public"},
	} {
		if config.Schema == "" {
			config.Schema = "sso_providers"
		}
		config.CurrentKeyVersion, config.RetainedKeys, config.MaximumDuration = 9, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{9: key}, 4*time.Second
		s, err := ssopg.NewSSOOrganizationDeletion(config)
		if err != nil {
			t.Fatal(name, err)
		}
		if err := s.CheckReadiness(f.ctx, f.pool.Raw()); !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal(name, "readiness accepted a mismatched composition", err)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Settle(f.ctx, tx, ssoOrganizationDeletionScope(t, x.start.config.TenantID, string(x.start.enable.proof.OrganizationID)))
		_ = tx.Rollback(f.ctx)
		if !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal(name, "settle accepted a mismatched composition", err)
		}
	}
}

// Domain verification composed without enterprise providers: the
// credential feature is not composed, so its table is swept when present and
// skipped when absent. The deleted organization's domain challenge
// capabilities are erased: legacy challenge rows are deleted and each
// retained generation keeps its row with the capability envelope erased
// once, citing this deletion.
func TestNativeSSOOrganizationDeletionErasesDomainChallengeCapabilities(t *testing.T) {
	f, _, _, _, _, _ := newDomainNativeInitialIssuance(t)
	vault, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil {
		t.Fatal(err)
	}
	sources := []migrations.Source{ssopg.SSOOrganizationDeletionDomainChallengeMigrationSource{Version: 2010, ValidationVersion: 2011}}
	if vault.TokenVault {
		installSSOOrganizationDeletionHistory(t, f)
	} else {
		sources = append(sources, ssopg.SSOOrganizationDeletionAcknowledgementMigrationSource{Schema: "sso_providers", Version: 2012})
	}
	for _, source := range sources {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install the domain challenge erasure", err)
		}
	}
	const tenant, organization = "org-test-basic", "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	counts := func() (generations, envelopes int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(capability_envelope) FROM sso.domain_challenge_generation_history
 WHERE tenant_id=$1 AND organization_id=$2`, tenant, organization).Scan(&generations, &envelopes); err != nil {
			t.Fatal(err)
		}
		return generations, envelopes
	}
	if generations, envelopes := counts(); generations == 0 || envelopes != generations {
		t.Fatal("the fixture issued no domain challenge generation", generations, envelopes)
	}
	custody, err := ssopg.ProviderDeletionSSOCustodyFromCatalogForTest(f.ctx, f.pool)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(9, [32]byte{0x6d})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssopg.NewSSOOrganizationDeletion(ssopg.SSOOrganizationDeletionConfig{Custody: custody, DomainChallenges: true,
		DomainChallengeGenerations: true, Schema: "sso_providers", CurrentKeyVersion: 9,
		RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{9: key}, MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckReadiness(f.ctx, f.pool.Raw()); err != nil {
		t.Fatal("the domain challenge composition is not ready", err)
	}
	scope := ssoOrganizationDeletionScope(t, tenant, organization)
	got := settleSSOOrganizationDeletion(t, f, s, scope)
	if len(got.Pending) != 0 || got.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("domain challenge erasure did not acknowledge applied", got.Pending)
	}
	generations, envelopes := counts()
	var legacy, cited int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso.domain_challenges WHERE tenant_id=$1 AND organization_id=$2),
 (SELECT count(*) FROM sso.domain_challenge_generation_history WHERE tenant_id=$1 AND organization_id=$2
  AND capability_erasure_source=decode(translate($3,'-_','+/')||'==','base64') AND capability_erased_at IS NOT NULL)`,
		tenant, organization, string(scope.CascadeID)).Scan(&legacy, &cited); err != nil {
		t.Fatal(err)
	}
	if generations == 0 || envelopes != 0 || legacy != 0 || cited != generations {
		t.Fatal("the domain challenge capabilities were not erased in place for this deletion", generations, envelopes, legacy, cited)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso.domain_challenge_generation_history SET method='https' WHERE tenant_id=$1 AND organization_id=$2`, tenant, organization); err == nil {
		t.Fatal("an erased generation accepted another change")
	}
}

// A provider opted into revocation keeps its credential only while it has a
// retained token set to revoke; with none left, the credential is deleted
// and no remote revocation is pending.
func TestNativeSSOOrganizationDeletionDeletesRevocableCredentialWithoutTokens(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	installSSOOrganizationDeletionHistory(t, f)
	installSSOOrganizationDeletionGrantLifecycle(t, f)
	tenant, organization := x.start.config.TenantID, string(x.start.enable.proof.OrganizationID)
	var sets, credentials int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND organization_id=$2),
 (SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2)`, string(tenant), organization).Scan(&sets, &credentials); err != nil ||
		sets != 0 || credentials == 0 {
		t.Fatal("the fixture must hold a credential and no token set", err, sets, credentials)
	}
	revocable := ssoOrganizationDeletionService(t, f, ssopg.ProviderGrantRevocationEndpoint{
		OrganizationID: x.start.enable.proof.OrganizationID, ProviderID: sso.ProviderID(x.started.ProviderID), URL: "https://idp.invalid/revoke"})
	got := settleSSOOrganizationDeletion(t, f, revocable, ssoOrganizationDeletionScope(t, tenant, organization))
	if slices.Contains(got.Pending, ssopg.SSOOrganizationDeletionPendingRemoteRevocation) {
		t.Fatal("a provider with no retained token set left remote revocation pending", got.Pending)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), organization).Scan(&credentials); err != nil || credentials != 0 {
		t.Fatal("a revocable provider with nothing to revoke kept its credential", err)
	}
}

// The organization's open SAML custody is retired in place under its guard
// triggers: an outstanding logout request drops its envelope and an
// unstarted IdP confirmation its binding, both citing this deletion. An
// unretired logout subject keeps the deletion pending.
func TestNativeSSOOrganizationDeletionRetiresOpenSAMLCustody(t *testing.T) {
	t.Run("logout-request", func(t *testing.T) {
		x := newNativeSAMLRequestRetirementFixtureWithLife(t, 0, 0)
		f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 832, ValidationVersion: 833})
		sessions := x.callback.start.start.config.Session.Schema
		installSSOSubjectRetirementBasis(t, f, sessions, 834)
		installSSOOrganizationDeletionForFixture(t, f)
		tenant, organization := string(x.record.TenantID), string(profile.OrganizationID)
		var open int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.saml_logout_requests
 WHERE tenant_id=$1 AND organization_id=$2 AND retired_at IS NULL AND request_envelope IS NOT NULL`, tenant, organization).Scan(&open); err != nil || open == 0 {
			t.Fatal("the fixture holds no outstanding logout request", err)
		}
		scope := ssoOrganizationDeletionScope(t, identity.TenantID(tenant), organization)
		// The logout start already revoked the subject's session, so the
		// subject is retired on the revoked basis in the same settlement.
		assertSSOOrganizationDeletionSubjectsRetired(t, f, ssoOrganizationDeletionServiceWith(t, f, sessions), scope, "revoked")
		var unretired, cited int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE retired_at IS NULL),
 count(*) FILTER(WHERE retired_at IS NOT NULL AND request_envelope IS NULL
  AND retirement_command_id=decode(translate($3,'-_','+/')||'==','base64') AND retirement_cascade_id=retirement_command_id)
 FROM sso_providers.saml_logout_requests WHERE tenant_id=$1 AND organization_id=$2`, tenant, organization, string(scope.CascadeID)).Scan(&unretired, &cited); err != nil ||
			unretired != 0 || cited != open {
			t.Fatal("the outstanding logout request was not retired for this deletion", err, unretired, cited)
		}
	})
	t.Run("logout-subject-live-session", func(t *testing.T) {
		f, tenant, organization, sessions := newSAMLLiveSubjectFixture(t)
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		installSSOSubjectRetirementBasis(t, f, sessions, 828)
		installSSOOrganizationDeletionForFixture(t, f)
		scope := ssoOrganizationDeletionScope(t, identity.TenantID(tenant), organization)
		service := ssoOrganizationDeletionServiceWith(t, f, sessions)
		got := settleSSOOrganizationDeletion(t, f, service, scope)
		if !slices.Contains(got.Pending, ssopg.SSOOrganizationDeletionPendingLogoutSubject) || got.Acknowledgement.Valid() {
			t.Fatal("a subject of a live session did not keep the deletion pending", got.Pending)
		}
		// Once its session is finally revoked the subject is retired.
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE `+sessions+`.sessions x SET state='revoked'
 FROM sso_providers.saml_logout_subjects s WHERE s.tenant_id=$1 AND s.organization_id=$2
 AND x.tenant_id=s.tenant_id AND x.user_id=s.user_id AND x.session_id=s.session_id AND x.state='active'`, tenant, organization); err != nil {
			t.Fatal("revoke the subject's session", err)
		}
		assertSSOOrganizationDeletionSubjectsRetired(t, f, service, scope, "revoked")
	})
	t.Run("logout-subject-expired", func(t *testing.T) {
		x := newNativeSAMLRequestRetirementFixtureWithLife(t, 0, 0)
		f, profile := x.callback.start.start.enable.f, x.callback.start.profiles[0]
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 832, ValidationVersion: 833})
		sessions := x.callback.start.start.config.Session.Schema
		installSSOSubjectRetirementBasis(t, f, sessions, 834)
		installSSOOrganizationDeletionForFixture(t, f)
		tenant, organization := string(x.record.TenantID), string(profile.OrganizationID)
		// The subject's expiry is its session's absolute expiry; backdate it
		// in test SQL past the immutability guard.
		if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE sso_providers.saml_logout_subjects DISABLE TRIGGER guard_saml_logout_subject_retirement;
UPDATE sso_providers.saml_logout_subjects SET issued_at=issued_at-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id='`+tenant+`' AND organization_id='`+organization+`';
ALTER TABLE sso_providers.saml_logout_subjects ENABLE TRIGGER guard_saml_logout_subject_retirement`); err != nil {
			t.Fatal(err)
		}
		scope := ssoOrganizationDeletionScope(t, identity.TenantID(tenant), organization)
		assertSSOOrganizationDeletionSubjectsRetired(t, f, ssoOrganizationDeletionServiceWith(t, f, sessions), scope, "expired")
	})
	t.Run("idp-confirmation", func(t *testing.T) {
		x := newNativeSAMLIDPAdmissionFixture(t)
		seedSAMLIDPLinkedRecipient(t, x)
		f := x.enable.f
		installNativeSAMLIDPConfirmationStorage(t, x, false)
		prepareNativeSAMLIDPConfirmation(t, x)
		installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationRetirementMigrationSource{Version: 826, ValidationVersion: 827})
		installSSOOrganizationDeletionForFixture(t, f)
		tenant, organization := string(x.enable.proof.TenantID), string(x.profile.OrganizationID)
		var open int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.saml_idp_confirmations
 WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL AND retired_at IS NULL AND binding_envelope IS NOT NULL`, tenant, organization).Scan(&open); err != nil || open == 0 {
			t.Fatal("the fixture holds no unstarted IdP confirmation", err)
		}
		scope := ssoOrganizationDeletionScope(t, identity.TenantID(tenant), organization)
		settleSSOOrganizationDeletion(t, f, ssoOrganizationDeletionService(t, f), scope)
		var unretired, cited int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE completed_at IS NULL AND retired_at IS NULL),
 count(*) FILTER(WHERE retired_at IS NOT NULL AND binding_envelope IS NULL AND confirmation_key_version IS NULL
  AND browser_digest IS NULL AND form_digest IS NULL AND retirement_command_id=decode(translate($3,'-_','+/')||'==','base64'))
 FROM sso_providers.saml_idp_confirmations WHERE tenant_id=$1 AND organization_id=$2`, tenant, organization, string(scope.CascadeID)).Scan(&unretired, &cited); err != nil ||
			unretired != 0 || cited != open {
			t.Fatal("the unstarted IdP confirmation was not retired for this deletion", err, unretired, cited)
		}
	})
}

// assertSSOOrganizationDeletionSubjectsRetired settles and proves every
// subject of the organization is retired for this deletion with basis.
func assertSSOOrganizationDeletionSubjectsRetired(t *testing.T, f *orgFixture, s *ssopg.SSOOrganizationDeletion, scope ssopg.SSOOrganizationDeletionScope, basis string) {
	t.Helper()
	got := settleSSOOrganizationDeletion(t, f, s, scope)
	if slices.Contains(got.Pending, ssopg.SSOOrganizationDeletionPendingLogoutSubject) {
		t.Fatal("an ended session's subject kept the deletion pending", basis, got.Pending)
	}
	var subjects, retired int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE retired_at IS NOT NULL AND retirement_basis=$3
 AND retirement_command_id=decode(translate($4,'-_','+/')||'==','base64') AND retirement_cascade_id=retirement_command_id
 AND subject_envelope IS NULL AND subject_digest IS NULL AND match_key_version IS NULL AND local_logout_command_id IS NULL)
 FROM sso_providers.saml_logout_subjects WHERE tenant_id=$1 AND organization_id=$2`, string(scope.TenantID), scope.OrganizationID, basis, string(scope.CascadeID)).
		Scan(&subjects, &retired); err != nil || subjects == 0 || retired != subjects {
		t.Fatal("the subjects were not retired for this deletion", basis, err, subjects, retired)
	}
}

// newSAMLLiveSubjectFixture signs a user in through a real SAML provider
// with logout subject custody, leaving a live session and its subject.
func newSAMLLiveSubjectFixture(t *testing.T) (*orgFixture, string, string, string) {
	t.Helper()
	start := newSAMLStartFixture(t)
	f := start.start.enable.f
	x := newNativeSAMLCallbackFixtureForLinkedUser(t, start, "owner")
	loginConfig := x.start.start.config
	ctx := f.ctx
	installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectMigrationSource{Version: 435})
	custody, err := ssopg.NewSAMLLogoutSubjectCustody(ssopg.SAMLLogoutSubjectCustodyConfig{
		KeyReference: loginConfig.KeyReference, CurrentMatchKey: 1, MatchKeys: map[uint32][32]byte{1: {0xa2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := ssopg.NewProviderSAMLLoginCompletionServiceWithLogoutSubject(x.start.start.service, ssopg.ProviderSAMLLoginCompletionConfig{
		Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
		Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
	}, func(_ context.Context, in ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedLoginResponse, error) {
		const format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		const index = "native-session-end-subject-index"
		until := in.Now.Add(time.Minute)
		return ssopg.SAMLVerifiedLoginResponse{
			Evidence: ssopg.SAMLVerifiedResponse{ResponseID: nativeSAMLCallbackResponseID, AssertionID: nativeSAMLCallbackAssertionID,
				ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index, AssertionExpiresAt: until, ValidUntil: until},
			LogoutSubject: ssopg.SAMLLogoutSubject{ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index,
				NameQualifier: in.IdentityProviderEntityID, SPNameQualifier: in.SPEntityID},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	completion, err = completion.WithLogoutSubjectCustody(custody)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue the original SAML session with subject custody", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	profile := x.start.profiles[0]
	return f, string(exact.TenantID), string(profile.OrganizationID), loginConfig.Session.Schema
}
