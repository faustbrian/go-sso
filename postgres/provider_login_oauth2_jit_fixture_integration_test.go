//go:build integration

package postgres_test

import (
	"context"
	"strconv"
	"testing"

	identifier "github.com/faustbrian/go-identifier/v2"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/faustbrian/go-sso"
	protocol "github.com/faustbrian/go-sso/oauth2"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const nativeOAuth2JITMailbox = "new-oauth2-member@example.com"

func nativeOAuth2JITConfig(t *testing.T, x providerOAuthLoginStartFixture) ssopg.ProviderOAuth2LoginJITConfig {
	t.Helper()
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "email-v1", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, CaseFold: true, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	parser, err := email.NewAddressParser(email.AddressPolicy{MaximumBytes: 254, Canonicalization: profile, PreserveDisplay: true})
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderOAuth2LoginJITConfig{Address: parser, Directory: kernel.SSOOAuth2JITDomainConfig{ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {0xd1}}}, Profiles: []ssopg.StaticOAuth2JITPolicy{{OrganizationID: x.profile.OrganizationID, ProviderID: x.profile.ProviderID, Version: 1, MappingVersion: x.profile.MappingVersion, MembershipVersion: 1, MaximumMembers: 100, MaximumPerUser: 100}}}
}

func nativeOAuth2JITAdapter(config ssopg.OAuth2ProtocolAdapterConfig) (sso.ProtocolAdapter, error) {
	return protocol.New(protocol.Config{Transaction: config.Transaction, CredentialGeneration: config.CredentialGeneration, Profile: config.Profile, IdentityProof: config.IdentityProof, Mapping: config.Mapping, Authorization: config.Authorization, CapabilityExpiresAt: config.CapabilityExpiresAt, Clock: config.Clock, HTTPClient: config.HTTPClient,
		Callback: &protocol.CallbackCustody{ObservedAt: config.ObservedAt, ValidUntil: config.ValidUntil, UseSecrets: config.UseSecrets, AcceptTokens: func(ctx context.Context, evidence protocol.CallbackEvidence, tokens oauth.TokenSet) (sso.TokenVersion, error) {
			return config.AcceptTokens(ctx, ssopg.OAuth2ProtocolEvidence{Transaction: evidence.Transaction, Assertion: evidence.Assertion, ExpiresAt: evidence.ExpiresAt}, tokens)
		}}})
}

func installNativeOAuth2JITJourneyMigrations(t *testing.T, f *orgFixture) {
	t.Helper()
	retirement := kernel.IdentifierMutationMigrationSource{Base: f.history, Version: 360}
	normalization := kernel.IdentifierNormalizationMigrationSource{Base: retirement, Version: 361}
	subject := kernel.SSOOIDCSubjectAvailabilityMigrationSource{Base: normalization, Version: 362}
	shared := mfapg.SSOOIDCJITFactorMigrationSource{Base: subject, Version: 363, ValidationVersion: 364, IndexVersion: 365}
	history, err := (mfapg.SSOOAuth2JITFactorMigrationSource{Base: shared, Version: 366, ValidationVersion: 367, IndexVersion: 368}).Load(f.ctx)
	if err != nil {
		t.Fatal("load existing native OAuth2 JIT prerequisites", err)
	}
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(history), backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install/replay existing OAuth2 JIT prerequisite history", err)
		}
	}
	f.history = append(migrationList(nil), history...)
}

func nativeOAuth2JITCounts(t *testing.T, x nativeOAuth2JourneyFixture) nativeJITCounts {
	t.Helper()
	var counts nativeJITCounts
	var version, credential string
	err := x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT
(SELECT count(*) FROM identity.users WHERE tenant_id=$1),
(SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1),
(SELECT count(*) FROM identity.accounts WHERE tenant_id=$1),
(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1),
(SELECT count(*) FROM identity.account_credentials WHERE tenant_id=$1),
(SELECT count(*) FROM organization.memberships WHERE tenant_id=$1),
(SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id=$1),
(SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1),
(SELECT count(*) FROM organization_sessions.sessions WHERE tenant_id=$1),
(SELECT count(*) FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1),
(SELECT count(*) FROM organization_sessions.families WHERE tenant_id=$1),
(SELECT count(*) FROM organization_sessions.session_issuances WHERE tenant_id=$1),owner_count,member_count,version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(x.start.config.TenantID), string(x.start.profile.OrganizationID)).Scan(&counts.users, &counts.identifiers, &counts.accounts, &counts.credentials, &counts.associations, &counts.members, &counts.factors, &counts.policies, &counts.sessions, &counts.tokens, &counts.families, &counts.issuances, &counts.owners, &counts.memberCount, &version, &credential)
	if err != nil {
		t.Fatal("observe original OAuth2 JIT graph", err)
	}
	counts.organizationVersion, err = strconv.ParseUint(version, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	counts.credentialVersion, err = strconv.ParseUint(credential, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}
