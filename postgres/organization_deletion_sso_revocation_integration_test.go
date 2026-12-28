//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

const ssoOrganizationDeletionRevocationActor = "organization-deletion-revoker"

type ssoOrganizationDeletionRevocationJourney struct {
	x        nativeOAuth2JourneyFixture
	f        *orgFixture
	callback identity.CommandID
	scope    ssopg.SSOOrganizationDeletionScope
	endpoint ssopg.ProviderGrantRevocationEndpoint
}

// newSSOOrganizationDeletionRevocationJourney signs a user in through a real
// OAuth2 provider whose fake IdP answers revocation per mode, installs the
// grant lifecycle and organization deletion histories, and admits a real
// deletion cascade row for the organization.
func newSSOOrganizationDeletionRevocationJourney(t *testing.T, mode string, admitted bool) ssoOrganizationDeletionRevocationJourney {
	t.Helper()
	x := newNativeOAuth2JourneyFixture(t, mode)
	f := x.start.enable.f
	for _, source := range []migrations.Source{
		ssopg.ProviderGrantFenceMigrationSource{Version: 355},
		ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 356},
		ssopg.SSOOrganizationDeletionGrantRevocationMigrationSource{Version: 357, ValidationVersion: 358},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal("install grant lifecycle migration", err)
		}
	}
	login, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || login.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("establish the real enterprise grant", err)
	}
	installSSOOrganizationDeletionHistory(t, f)
	if err := applyProviderMigration(t, f, organizationpg.DeletionCascadeMigrationSource{Version: 2100}); err != nil {
		t.Fatal("install the organization deletion cascades", err)
	}
	tenant, org := x.start.config.TenantID, string(x.start.profile.OrganizationID)
	scope := ssoOrganizationDeletionScope(t, tenant, org)
	if admitted {
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.deletion_cascades
 (tenant_id,organization_id,cascade_id,generation,plan_digest,organization_version,hold_version,status,command_id,admitted_at)
 SELECT $1::text,$2::text,$3::text,1,decode(repeat('ab',32),'hex'),o.version,1,5,$4,clock_timestamp() FROM organization.organizations o
 WHERE o.tenant_id=$1::text AND o.organization_id=$2::text`, string(tenant), org, string(scope.CascadeID), string(command)); err != nil {
			t.Fatal("admit the organization deletion", err)
		}
	}
	return ssoOrganizationDeletionRevocationJourney{x: x, f: f, callback: login.Completion.Binding.CommandID, scope: scope,
		endpoint: ssopg.ProviderGrantRevocationEndpoint{OrganizationID: x.start.profile.OrganizationID,
			ProviderID: x.start.profile.ProviderID, URL: "https://provider.example.com/revoke"}}
}

func (j ssoOrganizationDeletionRevocationJourney) revocation(t *testing.T) *ssopg.SSOOrganizationDeletionRevocation {
	t.Helper()
	s, err := ssopg.NewSSOOrganizationDeletionRevocation(j.x.completion, ssopg.SSOOrganizationDeletionRevocationConfig{
		ActorID: ssoOrganizationDeletionRevocationActor, Endpoints: []ssopg.ProviderGrantRevocationEndpoint{j.endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (j ssoOrganizationDeletionRevocationJourney) custody(t *testing.T) (tokenSets, retained, credentials int) {
	t.Helper()
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND organization_id=$2),
 (SELECT count(*) FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND organization_id=$2 AND token_ciphertext IS NOT NULL),
 (SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2)`,
		string(j.scope.TenantID), j.scope.OrganizationID).Scan(&tokenSets, &retained, &credentials); err != nil {
		t.Fatal(err)
	}
	return tokenSets, retained, credentials
}

// Each revocation outcome leaves no remote-grant secret behind: the token
// set and the credential are gone, and the acknowledgement is applied only
// for an acknowledged revocation, otherwise outcome-unknown with the receipt
// naming the outcome. A replay returns the receipt without a second send.
func TestNativeSSOOrganizationDeletionRevokesThenErases(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		outcome ssopg.ProviderGrantRevocationOutcome
		status  identity.LifecycleAcknowledgementStatus
	}{
		{"restorable-vault-revoke", ssopg.ProviderGrantRevocationAcknowledged, identity.LifecycleAcknowledgementApplied},
		{"restorable-vault-revoke-refused", ssopg.ProviderGrantRevocationRefused, identity.LifecycleAcknowledgementOutcomeUnknown},
		{"restorable-vault-revoke-unknown", ssopg.ProviderGrantRevocationUnknown, identity.LifecycleAcknowledgementOutcomeUnknown},
		// The fake provider would acknowledge; the send seam refuses before
		// sending, as a transport that fails before the request would.
		{"restorable-vault-revoke", ssopg.ProviderGrantRevocationNotSent, identity.LifecycleAcknowledgementOutcomeUnknown},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			j := newSSOOrganizationDeletionRevocationJourney(t, tc.mode, true)
			wantSends := int32(1)
			sends := 0
			revocation := j.revocation(t)
			if tc.outcome == ssopg.ProviderGrantRevocationNotSent {
				wantSends = 0
				revocation.RefuseSendForTest(&sends)
			}
			consumer := ssoOrganizationDeletionService(t, j.f, j.endpoint)
			if got := settleSSOOrganizationDeletion(t, j.f, consumer, j.scope); len(got.Pending) != 1 ||
				got.Pending[0] != ssopg.SSOOrganizationDeletionPendingRemoteRevocation {
				t.Fatal("the retained grant did not wait for revocation", got.Pending)
			}
			grants, err := revocation.RevocableGrants(j.f.ctx, j.scope)
			if err != nil || len(grants) != 1 || grants[0] != j.callback {
				t.Fatal("the retained grant was not listed for revocation", grants, err)
			}
			outcome, err := revocation.RevokeGrant(j.f.ctx, j.scope, j.callback)
			if err != nil || outcome != tc.outcome || j.x.revokes.Load() != wantSends {
				var journal string
				_ = j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object('state',state,'terminal',terminal_class)),'[]')::text
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.organization-deletion.revoke-grant'`, string(j.scope.TenantID)).Scan(&journal)
				t.Fatal("the revocation did not record the provider outcome", outcome, err, j.x.revokes.Load(), journal)
			}
			if again, err := revocation.RevokeGrant(j.f.ctx, j.scope, j.callback); err != nil || again != tc.outcome || j.x.revokes.Load() != wantSends {
				t.Fatal("a replay did not return the receipt without a second send", again, err, j.x.revokes.Load())
			}
			if tc.outcome == ssopg.ProviderGrantRevocationNotSent {
				var fences int
				if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*) FROM sso_providers.provider_grant_fences WHERE tenant_id=$1`,
					string(j.scope.TenantID)).Scan(&fences); err != nil || fences != 1 || sends != 1 {
					t.Fatal("an unsent revocation did not claim the grant's one fence exactly once", fences, sends, err)
				}
			}
			if grants, err := revocation.RevocableGrants(j.f.ctx, j.scope); err != nil || len(grants) != 0 {
				t.Fatal("an attempted grant was listed again", grants, err)
			}
			got := settleSSOOrganizationDeletion(t, j.f, consumer, j.scope)
			record := got.Acknowledgement.Record()
			if len(got.Pending) != 0 || record.Status != tc.status {
				t.Fatal("the settlement did not seal the revocation outcome", got.Pending, record.Status)
			}
			if tc.status == identity.LifecycleAcknowledgementOutcomeUnknown && record.LimitationCode != identity.LifecycleLimitationOutcomeUnknown {
				t.Fatal("an unacknowledged revocation was not sealed outcome-unknown", record.LimitationCode)
			}
			// After settlement removed or erased the grant, a replay still
			// returns this deletion's receipt without a second send.
			if again, err := revocation.RevokeGrant(j.f.ctx, j.scope, j.callback); err != nil || again != tc.outcome || j.x.revokes.Load() != wantSends {
				t.Fatal("a replay after settlement did not return the receipt", again, err, j.x.revokes.Load())
			}
			if _, retained, credentials := j.custody(t); retained != 0 || credentials != 0 {
				t.Fatal("a remote-grant secret outlived the deletion", retained, credentials)
			}
			var recorded string
			if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT outcome FROM sso_providers.provider_grant_revocation_receipts
 WHERE tenant_id=$1 AND callback_command_id=decode(translate($2::text,'-_','+/')||'==','base64')`, string(j.scope.TenantID), string(j.callback)).Scan(&recorded); err != nil ||
				recorded != string(tc.outcome) {
				t.Fatal("the receipt does not name the provider outcome", recorded, err)
			}
			// The audit is fixed before the send, so it links to the receipt by
			// the attempt: its bound command is the receipt's attempt.
			var audited int
			if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*) FROM audit.records r
 JOIN audit.identity_command_bindings b ON b.event_id=r.record_id
 JOIN sso_providers.provider_grant_revocation_receipts p ON p.attempt_command_id=b.command_id
 WHERE r.action='identity.sso.organization-deletion.revoke-grant' AND r.actor_id=$1 AND r.outcome=1
 AND p.tenant_id=$2 AND p.callback_command_id=decode(translate($3::text,'-_','+/')||'==','base64') AND p.outcome=$4`, ssoOrganizationDeletionRevocationActor,
				string(j.scope.TenantID), string(j.callback), string(tc.outcome)).Scan(&audited); err != nil || audited != 1 {
				t.Fatal("the service actor's audit does not link once to the receipt naming the outcome", audited, err)
			}
		})
	}
}

// The service actor cannot revoke a grant of an organization whose deletion
// is not admitted, nor a grant of another organization.
func TestNativeSSOOrganizationDeletionRevocationRefusesGrantOutsideDeletion(t *testing.T) {
	j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", false)
	revocation := j.revocation(t)
	if _, err := revocation.RevokeGrant(j.f.ctx, j.scope, j.callback); !errors.Is(err, sso.ErrForbidden) || errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a grant outside an admitted deletion was not refused definitely", err)
	}
	foreign := j.scope
	foreign.OrganizationID = "foreign-organization"
	if _, err := revocation.RevokeGrant(j.f.ctx, foreign, j.callback); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a grant of another organization was not refused", err)
	}
	if _, retained, _ := j.custody(t); retained != 1 || j.x.revokes.Load() != 0 {
		t.Fatal("a refused revocation changed custody or reached the provider", retained, j.x.revokes.Load())
	}
	var fences int
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*) FROM sso_providers.provider_grant_fences WHERE tenant_id=$1`, string(j.scope.TenantID)).Scan(&fences); err != nil || fences != 0 {
		t.Fatal("a refused revocation claimed the grant's one fence", fences, err)
	}
}

// The widened fence still refuses a purpose it does not list, as a definite
// check violation.
func TestNativeSSOOrganizationDeletionFenceRefusesUnlistedPurpose(t *testing.T) {
	j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", true)
	_, err := j.f.pool.Raw().Exec(j.f.ctx, `INSERT INTO sso_providers.provider_grant_fences
 (tenant_id,grant_command_id,token_version,attempt_command_id,attempt_purpose,attempt_generation,started_at)
 SELECT v.tenant_id,v.origin_command_id,v.token_version,decode(repeat('7a',16),'hex'),'identity.sso.unlisted-purpose',1,clock_timestamp()
 FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=$1 AND v.callback_command_id=$2`, string(j.scope.TenantID), string(j.callback))
	var violation *pgconn.PgError
	if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != "provider_grant_fences_attempt_purpose_check" {
		t.Fatal("a fence under an unlisted purpose was not refused by its purpose check", err)
	}
}

// Settlement binds the fence by purpose and attempt: a refresh fence is never
// settled by a deletion attempt's settlement, nor a deletion fence by an
// ordinary revocation's, even for the same attempt and grant.
func TestNativeSSOOrganizationDeletionSettleBindsFencePurpose(t *testing.T) {
	j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", true)
	ctx, pool, tenant := j.f.ctx, j.f.pool.Raw(), string(j.scope.TenantID)
	var user, version string
	var digest []byte
	if err := pool.QueryRow(ctx, `SELECT user_id,token_version::text,sha256(token_ciphertext) FROM sso_providers.provider_login_token_sets
 WHERE tenant_id=$1 AND callback_command_id=$2`, tenant, string(j.callback)).Scan(&user, &version, &digest); err != nil {
		t.Fatal(err)
	}
	callback, err := base64.RawURLEncoding.Strict().DecodeString(string(j.callback))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ fence, settle string }{
		{"identity.sso.provider-token.refresh", "identity.sso.organization-deletion.revoke-grant"},
		{"identity.sso.organization-deletion.revoke-grant", "identity.sso.provider-token.revoke"},
	} {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		attempt, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
			`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`,
		} {
			if _, err := pool.Exec(ctx, statement, attempt, tenant, tc.fence); err != nil {
				t.Fatal("stage the fenced attempt's command", tc.fence, err)
			}
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sso_providers.provider_grant_fences
 (tenant_id,grant_command_id,token_version,attempt_command_id,attempt_purpose,attempt_generation,started_at)
 SELECT v.tenant_id,v.origin_command_id,v.token_version,$3,$4,1,clock_timestamp()
 FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=$1 AND v.callback_command_id=$2`, tenant, string(j.callback), attempt, tc.fence); err != nil {
			t.Fatal("fence the grant under", tc.fence, err)
		}
		tag, err := pool.Exec(ctx, ssopg.SettleProviderGrantRevocationSQLForTest, tenant, user, callback, string(j.callback), version,
			attempt, "1", digest, bytes.Repeat([]byte{0x31}, 32), "acknowledged", true, tc.settle)
		if err != nil || tag.RowsAffected() != 0 {
			t.Fatal("a settlement under another purpose settled the fence", tc.fence, tc.settle, err, tag.RowsAffected())
		}
		if _, retained, _ := j.custody(t); retained != 1 {
			t.Fatal("a mismatched settlement removed the grant", tc.fence, tc.settle)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM sso_providers.provider_grant_fences WHERE tenant_id=$1 AND attempt_command_id=$2`, tenant, attempt); err != nil {
			t.Fatal("clear the staged fence", err)
		}
	}
}

// A grant from an earlier installation epoch can never be revoked: the
// revocation authenticates only with the current enabled installation. After
// the provider is disabled, updated or has its credential rotated, the
// deletion erases that grant, deletes the credential and seals the unrevoked
// grant limited instead of waiting forever.
func TestNativeSSOOrganizationDeletionErasesStaleEpochGrant(t *testing.T) {
	sql := func(statement string) func(*testing.T, ssoOrganizationDeletionRevocationJourney) {
		return func(t *testing.T, j ssoOrganizationDeletionRevocationJourney) {
			t.Helper()
			if _, err := j.f.pool.Raw().Exec(j.f.ctx, statement, string(j.scope.TenantID), j.scope.OrganizationID); err != nil {
				t.Fatal("move the provider past the grant's epoch", err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, ssoOrganizationDeletionRevocationJourney)
	}{
		// The administrator disables the provider through its native command.
		{"disabled", func(t *testing.T, j ssoOrganizationDeletionRevocationJourney) {
			t.Helper()
			provider := sso.ProviderID(j.x.start.profile.ProviderID)
			var version uint64
			if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT metadata_version::text::bigint FROM sso_providers.providers WHERE tenant_id=$1 AND provider_id=$2`,
				string(j.scope.TenantID), string(provider)).Scan(&version); err != nil {
				t.Fatal(err)
			}
			disposition, err := sso.NewActiveTransactionDisposition(provider, version, sso.ActiveTransactionRevoke)
			if err != nil {
				t.Fatal(err)
			}
			disabled, err := j.x.start.providers.ProviderDisableOAuth2(j.f.ctx,
				sso.ProviderDisableRequest{ProviderID: string(provider), ExpectedVersion: version, Reason: "Close the deleted organization's provider", ActiveTransactionDisposition: disposition})
			if err != nil || !disabled.Disabled {
				t.Fatal("disable the provider through its native command", err)
			}
		}},
		{"updated", sql(`UPDATE sso_providers.providers SET metadata_version=metadata_version+1 WHERE tenant_id=$1 AND organization_id=$2`)},
		{"rotated", sql(`UPDATE sso_providers.credentials SET generation=generation+1 WHERE tenant_id=$1 AND organization_id=$2`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", true)
			tc.mutate(t, j)
			revocation := j.revocation(t)
			if grants, err := revocation.RevocableGrants(j.f.ctx, j.scope); err != nil || len(grants) != 0 {
				t.Fatal("a stale-epoch grant was listed for revocation", grants, err)
			}
			got := settleSSOOrganizationDeletion(t, j.f, ssoOrganizationDeletionService(t, j.f, j.endpoint), j.scope)
			record := got.Acknowledgement.Record()
			if len(got.Pending) != 0 || record.Status != identity.LifecycleAcknowledgementLimited ||
				record.LimitationCode != identity.LifecycleLimitationExternalOperationUnsupported {
				t.Fatal("a stale-epoch grant was not erased and sealed limited", got.Pending, record.Status)
			}
			if _, retained, credentials := j.custody(t); retained != 0 || credentials != 0 || j.x.revokes.Load() != 0 {
				t.Fatal("a stale-epoch grant left custody or reached the provider", retained, credentials, j.x.revokes.Load())
			}
		})
	}
}

// With no provider opted into revocation, skipping the installation join
// keeps no grant, exactly as the join over an empty provider list does, for
// every token set, including a current-epoch OAuth2 grant.
func TestNativeSSOOrganizationDeletionKeptSkipMatchesJoin(t *testing.T) {
	j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", true)
	count := func(skip bool, providers []string) (n int) {
		t.Helper()
		if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*) FROM sso_providers.provider_login_token_sets v
 WHERE v.tenant_id=$2 AND `+ssopg.KeptSQLForTest("v", "$1", skip), providers, string(j.scope.TenantID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if skipped, joined := count(true, []string{}), count(false, []string{}); skipped != 0 || joined != 0 {
		t.Fatal("the skip and the join disagree for a graph without revocable providers", skipped, joined)
	}
	// The join is not vacuous: the same grant is kept once its provider is listed.
	if kept := count(false, []string{string(j.x.start.profile.ProviderID)}); kept != 1 {
		t.Fatal("the join did not keep the current-epoch grant of a listed provider", kept)
	}
}

// The size bounds in the shared installation epoch are also table checks, so
// a grant cannot sit at an installation that violates only a size bound:
// such an installation cannot be written, and no grant is ever kept for an
// installation the revocation would refuse.
func TestNativeSSOOrganizationDeletionEpochSizeBoundsAreTableEnforced(t *testing.T) {
	j := newSSOOrganizationDeletionRevocationJourney(t, "restorable-vault-revoke", true)
	for name, statement := range map[string]string{
		"configuration envelope": `UPDATE sso_providers.providers SET configuration_envelope=decode(repeat('00',65537),'hex') WHERE tenant_id=$1 AND organization_id=$2`,
		"credential envelope":    `UPDATE sso_providers.credentials SET envelope=decode(repeat('00',32769),'hex') WHERE tenant_id=$1 AND organization_id=$2`,
		"credential context":     `UPDATE sso_providers.credentials SET credential_context=decode(repeat('00',4097),'hex') WHERE tenant_id=$1 AND organization_id=$2`,
	} {
		_, err := j.f.pool.Raw().Exec(j.f.ctx, statement, string(j.scope.TenantID), j.scope.OrganizationID)
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" {
			t.Fatal("an installation violating only its", name, "bound was written", err)
		}
	}
	if grants, err := j.revocation(t).RevocableGrants(j.f.ctx, j.scope); err != nil || len(grants) != 1 {
		t.Fatal("the current-epoch grant is no longer kept after the refused writes", grants, err)
	}
}
