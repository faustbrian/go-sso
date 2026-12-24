package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSSOCustody declares which optional sso custody features
// this deployment composes. The sso deletion consumer drains exactly these,
// and the logout request operations read receipts only when responses are
// composed. CheckProviderDeletionSSOCustodyReadiness verifies the declaration
// against the catalog at startup; a deployment whose schema disagrees is
// refused there rather than guessed at run time.
type ProviderDeletionSSOCustody struct {
	LoginTransactions bool
	// The three SAML custody tables require their retirement migrations.
	SAMLIDPConfirmations bool
	SAMLLogoutRequests   bool
	SAMLLogoutResponses  bool
	SAMLLogoutSubjects   bool
	TokenVault           bool
	GrantFences          bool
	// GrantRefreshReceipts and GrantRevocationReceipts settle in-flight
	// grant calls; each needs GrantFences.
	GrantRefreshReceipts    bool
	GrantRevocationReceipts bool
	DirectorySync           bool
}

func (c ProviderDeletionSSOCustody) valid() bool {
	return (!c.SAMLLogoutResponses || c.SAMLLogoutRequests) && (!c.GrantFences || c.TokenVault) &&
		(!c.GrantRefreshReceipts || c.GrantFences) && (!c.GrantRevocationReceipts || c.GrantFences)
}

type ssoCustodyTable struct {
	table    string
	composed bool
	// column must exist when composed: the retirement migration's marker.
	column string
}

func (c ProviderDeletionSSOCustody) tables() []ssoCustodyTable {
	return []ssoCustodyTable{
		{"sso_providers.login_transactions", c.LoginTransactions, ""},
		// Enabling a provider stores its credential, and the sso
		// acknowledgement needs the committed credential erasure, so the
		// credential table is always part of the custody.
		{"sso_providers.credentials", true, ""},
		{"sso_providers.saml_idp_confirmations", c.SAMLIDPConfirmations, "retired_at"},
		{"sso_providers.saml_logout_requests", c.SAMLLogoutRequests, "retired_at"},
		{"sso_providers.saml_logout_responses", c.SAMLLogoutResponses, ""},
		// The retirement basis marks both subject retirement migrations.
		{"sso_providers.saml_logout_subjects", c.SAMLLogoutSubjects, "retirement_basis"},
		{"sso_providers.provider_login_token_sets", c.TokenVault, ""},
		{"sso_providers.provider_grant_fences", c.GrantFences, ""},
		{"sso_providers.provider_grant_refresh_receipts", c.GrantRefreshReceipts, ""},
		{"sso_providers.provider_grant_revocation_receipts", c.GrantRevocationReceipts, ""},
		{"sso_providers.directory_sync_generations", c.DirectorySync, ""},
	}
}

// WithProviderDeletionSSOCustody selects the composed custody declaration.
// The receiver is unchanged.
func (s *ProviderService) WithProviderDeletionSSOCustody(c ProviderDeletionSSOCustody) (*ProviderService, error) {
	if s == nil || s.pool == nil || !c.valid() {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.deletionSSOCustody = &c
	return &selected, nil
}

// CheckProviderDeletionSSOCustodyReadiness verifies the composed custody
// declaration against the catalog: every composed table exists (with its
// retirement column where one is required) and every table left out is
// absent. Call it at startup; ErrUnavailable means the deployment and its
// composition disagree. The acknowledgement and the expired request
// retirement repeat the same verification inside their Work, so a
// deployment that skipped readiness still fails closed.
func (s *ProviderService) CheckProviderDeletionSSOCustodyReadiness(ctx context.Context) error {
	if ctx == nil || s == nil || s.pool == nil {
		return sso.ErrInvalidInput
	}
	if s.deletionSSOCustody == nil {
		return sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := verifySSOCustody(ctx, poolRows{s.pool.Raw()}, *s.deletionSSOCustody); err != nil {
		return providerError(ctx, err)
	}
	if s.deletionSSOCustody.SAMLLogoutSubjects {
		// Revoked subjects are retired on the session owner's proof, which
		// needs revocation to be final in the configured session schema, and
		// the basis migration must have finished: its check validated and the
		// old custody check, which demands a local logout, dropped.
		var final, basis bool
		if err := s.pool.Raw().QueryRow(ctx, ssoSessionRevocationFinalSQL, s.config.Session.Schema).Scan(&final); err != nil {
			return providerError(ctx, err)
		}
		if err := s.pool.Raw().QueryRow(ctx, ssoSubjectRetirementBasisReadySQL).Scan(&basis); err != nil {
			return providerError(ctx, err)
		}
		if !final || !basis {
			return sso.ErrUnavailable
		}
	}
	return nil
}

// ssoSessionRevocationFinalSQL checks the configured session schema has the
// sessions table with its state column and the enabled final-revocation
// trigger.
const ssoSessionRevocationFinalSQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
 WHERE a.attrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.sessions') AND a.attname='state' AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.sessions')
 AND t.tgname='keep_session_revocation_final' AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal)`

// verifySSOCustody checks the declaration against the catalog. It verifies
// and never chooses: any mismatch is Unavailable.
func verifySSOCustody(ctx context.Context, q ssoDrainQueryer, custody ProviderDeletionSSOCustody) error {
	for _, t := range custody.tables() {
		var present, column bool
		err := q.scanRow(ctx, `SELECT to_regclass($1) IS NOT NULL,
 $2='' OR EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass($1) AND attname=$2 AND NOT attisdropped)`,
			[]any{t.table, t.column}, &present, &column)
		if err != nil {
			return err
		}
		if present != t.composed || (t.composed && !column) {
			return identity.UnavailableError{}
		}
	}
	return nil
}

const ssoSubjectRetirementBasisReadySQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='sso_providers.saml_logout_subjects'::regclass AND conname='saml_logout_subject_basis_check' AND convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='sso_providers.saml_logout_subjects'::regclass AND conname='saml_logout_subject_custody_check')`
