//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionSessionConsumerRevokesOriginalOIDCIssuance(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	issued, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 1 {
		t.Fatal("commit the genuine native OIDC callback before provider deletion", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.Authentication.Proof.Method != "sso-oidc" {
		t.Fatal("retain the original native OIDC session provenance", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	profile := x.start.config.Profiles[0]
	admin := nativeProviderDeletionService(t, x.start.enable.base, false)
	assertNativeProviderDeletionSessionProtocol(t, f, x.start.config.Session, admin, profile.ProviderID,
		profile.ProviderVersion, "oidc", issued.Completion.Binding.CommandID, exact, func() {
			if x.posts.Load() != 1 {
				t.Fatal("local OIDC session revocation or replay contacted the provider")
			}
		})
}

func TestNativeProviderDeletionSessionConsumerRevokesOriginalOAuth2Issuance(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "linked-member")
	f := x.start.enable.f
	issued, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted ||
		x.posts.Load() != 1 || x.identities.Load() != 1 {
		t.Fatal("commit the genuine installed-provider plain OAuth2 callback before deletion", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.Authentication.Proof.Method != "sso-oauth2" {
		t.Fatal("retain the original plain OAuth2 session provenance", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	profile := x.start.profile
	admin := nativeProviderDeletionService(t, x.start.providers, false)
	assertNativeProviderDeletionSessionProtocol(t, f, x.start.config.Session, admin, profile.ProviderID,
		profile.ProviderVersion, "oauth2", issued.Completion.Binding.CommandID, exact, func() {
			if x.posts.Load() != 1 || x.identities.Load() != 1 || x.revokes.Load() != 0 || x.refreshes.Load() != 0 {
				t.Fatal("local plain OAuth2 session revocation or replay contacted a provider endpoint")
			}
		})
}

func assertNativeProviderDeletionSessionProtocol(t *testing.T, f *orgFixture, config sessionpg.Config,
	admin *ssopg.ProviderService, provider sso.ProviderID, version uint64, protocol string,
	issuance identity.CommandID, exact session.SessionSpec, assertNoProviderCalls func(),
) {
	t.Helper()
	ctx := f.ctx
	store, err := sessionpg.NewRepository(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Get(ctx, exact.TenantID, exact.SessionID)
	if err != nil || before.Revoked || before.FamilyRevoked || exact.SessionID == "session-owner" {
		t.Fatal("establish a real active callback session distinct from the operator's password session", err)
	}
	rawIssuance, err := base64.RawURLEncoding.Strict().DecodeString(string(issuance))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawIssuance)
	purpose := "identity.sso.oidc-callback"
	if protocol == "oauth2" {
		purpose = "identity.sso.oauth-callback"
	}
	var anchored bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_sessions.session_issuances i
 JOIN identity.account_credentials m ON (m.tenant_id,m.user_id)=(i.tenant_id,i.user_id)
 JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(m.tenant_id,m.user_id,m.account_id)
 JOIN sso_providers.providers p ON p.tenant_id=i.tenant_id AND p.provider_id=$6
 WHERE i.tenant_id=$1 AND i.command_id=$2 AND i.session_id=$3 AND i.family_id=$4
 AND m.credential_id=$5 AND a.linked AND p.enabled AND p.protocol=$7
 AND i.purpose=$8)`, exact.TenantID, rawIssuance, exact.SessionID, exact.FamilyID,
		exact.Authentication.CredentialID, provider, protocol, purpose).Scan(&anchored); err != nil || !anchored {
		t.Fatal("prove genuine native issuance and linked credential before deleting its provider", err)
	}
	steps, err := (sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{Schema: "organization_sessions",
		Version: 826, ValidationVersion: 827, PreviousConstraint: "session_revocations_purpose_check"}).Load(ctx)
	if err != nil {
		t.Fatal("load the session owner's explicit provider-deletion revocation opt-in", err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install the native provider-deletion session purpose", err)
		}
	}
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit the exact native provider deletion generation", err)
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	residual, err := store.Get(ctx, exact.TenantID, exact.SessionID)
	if err != nil || residual.Revoked || residual.FamilyRevoked {
		t.Fatal("provider deletion admission alone must leave the durable target for the session consumer", err)
	}
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuance',(SELECT to_jsonb(i) FROM organization_sessions.session_issuances i WHERE i.command_id=$3),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$4),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$5),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$5))`,
			exact.TenantID, exact.SessionID, rawIssuance, provider, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe retained siblings, families, original issuance and pending deletion", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		observed := readPreserved()
		defer clear(observed)
		if !bytes.Equal(preserved, observed) {
			t.Fatal("one-target revocation changed another session, family, original issuance or deletion consumer")
		}
		var pending, passwordActive bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.provider_id=$2 AND p.protocol=$4 AND NOT p.enabled AND p.metadata_version=c.aggregate_version
 AND c.cascade_id=$3 AND c.generation=1 AND c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='identity/session' AND u.state='pending')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')),
 EXISTS(SELECT 1 FROM organization_sessions.sessions WHERE tenant_id=$1 AND session_id='session-owner' AND state='active'
 AND record->'Authentication'->>'CredentialID'='password')`, exact.TenantID, provider, rawCascade, protocol).Scan(&pending, &passwordActive); err != nil || !pending || !passwordActive {
			t.Fatal("the exact session consumer must remain pending and the ordinary password session active", err)
		}
		assertNoProviderCalls()
	}
	assertPreserved()
	if _, err := admin.ApplyProviderDeletionSession(ctx, provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation+1, issuance); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a substituted deletion generation acquired session authority", err)
	}
	assertPreserved()
	var first identity.CommandResult
	for attempt := range 2 {
		receipt, err := admin.ApplyProviderDeletionSession(ctx, provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issuance)
		if err != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil ||
			receipt.Binding.RecordID != exact.SessionID || receipt.Binding.ActorID != "owner" || receipt.Feature.BeforeVersion != exact.Version || receipt.Feature.AfterVersion != exact.Version+1 {
			t.Fatal("durably revoke and replay the original protocol session through ordinary deletion authority", err)
		}
		current, err := store.Get(ctx, exact.TenantID, exact.SessionID)
		if err != nil || !current.Revoked || current.FamilyRevoked {
			t.Fatal("the selected callback session must be durably revoked without revoking its family", err)
		}
		actual, err := current.Session.Bindings()
		if err != nil || actual.SessionID != exact.SessionID || actual.FamilyID != exact.FamilyID || actual.UserID != exact.UserID ||
			actual.Version != exact.Version || actual.Authentication != exact.Authentication {
			t.Fatal("revocation replaced the native original session or authentication provenance", err)
		}
		rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(receipt.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		var revocations, audits, events int
		err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.session_revocations WHERE tenant_id=$1 AND session_id=$2 AND command_id=$3 AND before_version=$4 AND after_version=$4+1 AND purpose='identity.sso.provider-deletion.session-revoke'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-revoke' AND subject_id=$2 AND outcome=1),
 (SELECT count(*) FROM identity_outbox_bindings b JOIN outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$3 AND m.topic='session.revoked.v1')`,
			exact.TenantID, exact.SessionID, rawCommand, exact.Version).Scan(&revocations, &audits, &events)
		clear(rawCommand)
		if err != nil || revocations != 1 || audits != 1 || events != 1 {
			t.Fatal("retain exactly one native journal transition, successful audit and bound session event", err)
		}
		if attempt == 0 {
			first = receipt
		} else if receipt.Binding != first.Binding || receipt.AuditEventID != first.AuditEventID {
			t.Fatal("replay replaced the original committed revocation command or audit")
		}
		assertPreserved()
	}
}
