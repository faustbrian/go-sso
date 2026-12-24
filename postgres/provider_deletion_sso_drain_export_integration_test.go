//go:build integration

package postgres

import (
	"context"
	"encoding/base64"

	database "github.com/faustbrian/go-postgres"
)

// ProviderDeletionSSOCustodyFromCatalogForTest declares exactly the custody
// tables the fixture installed. Production composes this explicitly; only
// fixtures, which install varying subsets, read it from the catalog.
func ProviderDeletionSSOCustodyFromCatalogForTest(ctx context.Context, pool *database.Pool) (ProviderDeletionSSOCustody, error) {
	var out ProviderDeletionSSOCustody
	fields := map[string]*bool{
		"sso_providers.login_transactions":                 &out.LoginTransactions,
		"sso_providers.saml_idp_confirmations":             &out.SAMLIDPConfirmations,
		"sso_providers.saml_logout_requests":               &out.SAMLLogoutRequests,
		"sso_providers.saml_logout_responses":              &out.SAMLLogoutResponses,
		"sso_providers.saml_logout_subjects":               &out.SAMLLogoutSubjects,
		"sso_providers.provider_login_token_sets":          &out.TokenVault,
		"sso_providers.provider_grant_fences":              &out.GrantFences,
		"sso_providers.provider_grant_refresh_receipts":    &out.GrantRefreshReceipts,
		"sso_providers.provider_grant_revocation_receipts": &out.GrantRevocationReceipts,
		"sso_providers.directory_sync_generations":         &out.DirectorySync,
	}
	for table, field := range fields {
		if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(field); err != nil {
			return out, err
		}
	}
	return out, nil
}

// SSODrainLimitationsForTest reports what still keeps the sso deletion
// consumer of the provider pending, as the acknowledgement checks it, for
// the custody the fixture installed.
func SSODrainLimitationsForTest(ctx context.Context, pool *database.Pool, tenant, organization, provider, cascade string) ([]string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cascade)
	if err != nil {
		return nil, err
	}
	custody, err := ProviderDeletionSSOCustodyFromCatalogForTest(ctx, pool)
	if err != nil {
		return nil, err
	}
	return ssoDrainLimitations(ctx, poolRows{pool.Raw()}, custody, []any{tenant, organization, provider, raw, "1"})
}
