//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionSessionConsumerRevokesOriginalSAMLIDPIssuance(t *testing.T) {
	assertNativeSAMLIDPConfirmationJourney(t, false, func(x *nativeSAMLIDPAdmissionFixture, issued ssopg.ProviderLoginCallbackResult, verifications func() int) {
		f, ctx := x.enable.f, x.enable.f.ctx
		exact, err := issued.Issuance.Session.Bindings()
		if err != nil || exact.Authentication.Proof.Method != "sso-saml" || exact.Authentication.CredentialID != "idp-credential" ||
			exact.SessionID == "session-owner" || verifications() != 1 {
			t.Fatal("retain the real confirmation-issued session and one unsolicited verification", err)
		}
		rawIssuance, err := base64.RawURLEncoding.Strict().DecodeString(string(issued.Completion.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(rawIssuance)
		var genuine bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM organization_sessions.session_issuances i
 JOIN sso_providers.saml_idp_confirmations p ON p.tenant_id=i.tenant_id AND p.completion_command_id=i.command_id
 WHERE i.tenant_id=$1 AND i.command_id=$2 AND i.session_id=$3 AND i.family_id=$4
 AND i.purpose='identity.sso.saml-idp-init' AND p.completed_at IS NOT NULL AND p.user_id=i.user_id AND p.provider_id=$5)`,
			exact.TenantID, rawIssuance, exact.SessionID, exact.FamilyID, x.profile.ProviderID).Scan(&genuine); err != nil || !genuine {
			t.Fatal("prove original native arrival and committed confirmation produced this exact session", err)
		}
		store, err := sessionpg.NewRepository(f.pool, x.enable.config.Session)
		if err != nil {
			t.Fatal(err)
		}
		before, err := store.Get(ctx, exact.TenantID, exact.SessionID)
		if err != nil || before.Revoked || before.FamilyRevoked {
			t.Fatal("establish the active IdP confirmation-issued session at its durable owner", err)
		}
		revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
			Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 394,
		}, Version: 826}).Load(ctx)
		if err != nil || len(revocations) != 3 {
			t.Fatal("load only the missing native one-session revocation journal", err)
		}
		installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
		installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
			Schema: "organization_sessions", Version: 827, ValidationVersion: 828, PreviousConstraint: "session_revocations_purpose_check",
		})
		installNativeProviderDeletionHistory(t, f, false)
		admin := nativeProviderDeletionService(t, x.enable.base, false)
		deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(x.profile.ProviderID), ExpectedVersion: x.profile.ProviderVersion})
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("commit the exact IdP provider deletion after its genuine confirmation issuance", err)
		}
		rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(rawCascade)
		residual, err := store.Get(ctx, exact.TenantID, exact.SessionID)
		if err != nil || residual.Revoked || residual.FamilyRevoked {
			t.Fatal("provider deletion admission alone cannot establish durable session revocation", err)
		}
		readPreserved := func() []byte {
			t.Helper()
			var state []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuance',(SELECT to_jsonb(i) FROM organization_sessions.session_issuances i WHERE i.command_id=$3),
 'confirmation',(SELECT to_jsonb(p) FROM sso_providers.saml_idp_confirmations p WHERE p.tenant_id=$1 AND p.completion_command_id=$3),
 'credential',(SELECT to_jsonb(k) FROM identity.credential_references k WHERE k.tenant_id=$1 AND k.user_id=$6 AND k.credential_id=$7),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$4),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$5),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$5))`,
				exact.TenantID, exact.SessionID, rawIssuance, x.profile.ProviderID, rawCascade, exact.UserID, exact.Authentication.CredentialID).Scan(&state); err != nil {
				t.Fatal("read retained sessions, original confirmation and exact unacknowledged deletion generation", err)
			}
			return state
		}
		preserved := readPreserved()
		defer clear(preserved)
		assertPreserved := func() {
			t.Helper()
			after := readPreserved()
			defer clear(after)
			if !bytes.Equal(preserved, after) || verifications() != 1 {
				t.Fatal("local IdP session revocation changed another session, family, confirmation or provider state, or reverified the IdP response")
			}
			var pending, passwordActive bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.provider_id=$2 AND p.protocol='saml' AND NOT p.enabled AND p.metadata_version=c.aggregate_version
 AND c.cascade_id=$3 AND c.generation=1 AND c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='identity/session' AND u.state='pending')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')),
 EXISTS(SELECT 1 FROM organization_sessions.sessions WHERE tenant_id=$1 AND session_id='session-owner' AND state='active'
 AND record->'Authentication'->>'CredentialID'='password')`, exact.TenantID, x.profile.ProviderID, rawCascade).Scan(&pending, &passwordActive); err != nil || !pending || !passwordActive {
				t.Fatal("retain the pending native session consumer and the ordinary operator password session", err)
			}
		}
		assertPreserved()
		if _, err := admin.ApplyProviderDeletionSession(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation+1, issued.Completion.Binding.CommandID); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("a different provider deletion generation acquired IdP-issued session authority", err)
		}
		assertPreserved()
		var original identity.CommandResult
		for attempt := range 2 {
			receipt, err := admin.ApplyProviderDeletionSession(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
			if err != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil ||
				receipt.Binding.RecordID != exact.SessionID || receipt.Binding.ActorID != "owner" || receipt.Feature.BeforeVersion != exact.Version || receipt.Feature.AfterVersion != exact.Version+1 {
				t.Fatal("apply and replay native revocation of the genuine confirmation-issued session", err)
			}
			current, err := store.Get(ctx, exact.TenantID, exact.SessionID)
			if err != nil || !current.Revoked || current.FamilyRevoked {
				t.Fatal("durably revoke only the IdP-issued target session, not its family", err)
			}
			actual, err := current.Session.Bindings()
			if err != nil || actual.SessionID != exact.SessionID || actual.FamilyID != exact.FamilyID || actual.UserID != exact.UserID ||
				actual.Version != exact.Version || actual.Authentication != exact.Authentication {
				t.Fatal("revocation changed original confirmation session provenance", err)
			}
			rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(receipt.Binding.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			var journal, audits, events int
			err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.session_revocations WHERE tenant_id=$1 AND session_id=$2 AND command_id=$3 AND purpose='identity.sso.provider-deletion.session-revoke' AND before_version=$4::numeric AND after_version=$4::numeric+1),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-revoke' AND subject_id=$2 AND outcome=1),
 (SELECT count(*) FROM identity_outbox_bindings b JOIN outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$3 AND m.topic='session.revoked.v1')`,
				exact.TenantID, exact.SessionID, rawCommand, strconv.FormatUint(exact.Version, 10)).Scan(&journal, &audits, &events)
			clear(rawCommand)
			if err != nil || journal != 1 || audits != 1 || events != 1 {
				t.Fatal("retain one durable revocation, successful audit and bound event across IdP issuance replay", err)
			}
			if attempt == 0 {
				original = receipt
			} else if receipt.Binding != original.Binding || receipt.AuditEventID != original.AuditEventID {
				t.Fatal("IdP session revocation replay replaced the original command or audit")
			}
			assertPreserved()
		}
	})
}
