//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// This deliberately exposes no user or session selector. The original native
// issuance must determine the one provider credential/account/session anchor.
type providerDeletionSessionApplier interface {
	ApplyProviderDeletionSession(context.Context, sso.ProviderID, organization.CascadeID, uint64, identity.CommandID) (identity.CommandResult, error)
}

func TestNativeProviderDeletionSessionConsumerRevokesOriginalProviderIssuance(t *testing.T) {
	start := newSAMLStartFixture(t)
	f, profile := start.start.enable.f, start.profiles[0]
	ctx := f.ctx
	const member = "member"
	tenant := start.start.config.TenantID
	f.seedUser(t, tenant, member)
	var version string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2`, tenant, profile.OrganizationID).Scan(&version); err != nil {
		t.Fatal("read the exact organization before adding the distinct member", err)
	}
	organizationVersion, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(tenant), member, organization.RoleMember, organizationVersion)
	x := newNativeSAMLCallbackFixtureForLinkedUser(t, start, member)
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted ||
		issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.calls != 1 {
		t.Fatal("commit a genuine native linked-member SAML session", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.TenantID != tenant || exact.UserID != member ||
		exact.Authentication.Proof.Method != "sso-saml" || exact.Authentication.CredentialID != "saml-provider-credential" ||
		string(issued.Completion.Binding.CommandID) != x.callback {
		t.Fatal("retain the exact native SAML issuance and original authentication credential", err)
	}
	namespace, err := ssopg.SSOSAMLAccountProviderNamespace(profile.OrganizationID, profile.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	var exactAnchor bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM organization_sessions.session_issuances i
 JOIN identity.account_credentials m ON (m.tenant_id,m.user_id)=(i.tenant_id,i.user_id)
 JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(m.tenant_id,m.user_id,m.account_id)
 JOIN identity.credential_references c ON (c.tenant_id,c.user_id,c.credential_id)=(m.tenant_id,m.user_id,m.credential_id)
 WHERE i.tenant_id=$1 AND i.command_id=$2 AND i.purpose='identity.sso.saml-acs' AND i.session_id=$3 AND i.family_id=$4
 AND m.credential_id=$5 AND a.provider=$6 AND a.issuer=$7 AND a.subject=$8 AND a.linked
 AND c.kind=3 AND c.owner='sso' AND c.enabled AND c.version=$9::numeric)`,
		exact.TenantID, x.binary, exact.SessionID, exact.FamilyID, exact.Authentication.CredentialID, namespace,
		nativeSAMLCallbackIssuer, nativeSAMLCallbackSubject, strconv.FormatUint(exact.Authentication.CredentialVersion, 10)).Scan(&exactAnchor); err != nil || !exactAnchor {
		t.Fatal("prove the original provider-derived session through its actual issuance, credential and linked account", err)
	}
	store, err := sessionpg.NewRepository(f.pool, x.start.start.config.Session)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Get(ctx, exact.TenantID, exact.SessionID)
	if err != nil || before.Revoked || before.FamilyRevoked {
		t.Fatal("establish the original retained active session at its native storage owner", err)
	}
	sibling := newNativeSAMLProviderSibling(t, x, nil)
	assertSiblingRetained := func() {
		t.Helper()
		observed, err := store.Get(ctx, sibling.Session.TenantID, sibling.Session.SessionID)
		if err != nil || observed.Revoked || observed.FamilyRevoked {
			t.Fatal("session issued through a different provider must remain durably active", err)
		}
		current, err := observed.Session.Bindings()
		if err != nil || current.Authentication != sibling.Session.Authentication || current.Version != sibling.Session.Version {
			t.Fatal("the other provider's original session authority changed", err)
		}
	}
	assertSiblingRetained()
	readTarget := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('session',to_jsonb(s),'family',to_jsonb(g))
 FROM organization_sessions.sessions s JOIN organization_sessions.families g USING(tenant_id,family_id,user_id)
 WHERE s.tenant_id=$1 AND s.session_id=$2`, exact.TenantID, exact.SessionID).Scan(&state); err != nil {
			t.Fatal("read original durable session and family without an online authorization claim", err)
		}
		return state
	}
	original := readTarget()
	defer clear(original)
	var passwordPresent bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization_sessions.sessions
 WHERE tenant_id=$1 AND session_id='session-owner' AND state='active'
 AND record->'Authentication'->>'CredentialID'='password')`, exact.TenantID).Scan(&passwordPresent); err != nil || !passwordPresent {
		t.Fatal("the fixture must retain a distinct ordinary password session", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET deletion_legal_hold=true,deletion_legal_hold_version=2
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, tenant, profile.OrganizationID, profile.ProviderID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("freeze the provider's real retention policy before deletion", err)
	}
	admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit one real provider deletion generation", err)
	}
	rawCascade := nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID))
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=c.cascade_id
 AND p.metadata_version=c.aggregate_version AND c.generation=1 AND c.state='pending'
 AND p.deletion_legal_hold AND c.legal_hold
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type='enterprise_provider.deletion_requested.v1'
 AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u
  WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id
  AND u.generation=c.generation AND u.consumer_id='identity/session' AND u.contract_version=1 AND u.state='pending')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND c.cascade_id=$4`,
		exact.TenantID, profile.OrganizationID, profile.ProviderID, rawCascade).Scan(&pending); err != nil || !pending {
		t.Fatal("prove committed deletion with the exact native session consumer still pending", err)
	}
	residual, err := store.Get(ctx, exact.TenantID, exact.SessionID)
	afterAdmission := readTarget()
	unchanged := bytes.Equal(original, afterAdmission)
	clear(afterAdmission)
	if err != nil || residual.Revoked || residual.FamilyRevoked || !unchanged {
		t.Fatal("provider deletion admission must leave this actual durable session residual for the native session consumer", err)
	}
	assertSiblingRetained()
	// A changed organization epoch may already deny online authentication. It
	// does not establish the durable revocation required of identity/session.
	applier, ok := any(admin).(providerDeletionSessionApplier)
	if !ok {
		t.Fatal("provider deletion has no generation-bound native session consumer for its retained original SAML issuance")
	}
	revocation, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 370,
	}, Version: 432}).Load(ctx)
	if err != nil || len(revocation) != 3 || revocation[2].Version() != 432 {
		t.Fatal("load the existing native revocation journal", err)
	}
	installSAMLIDPStorage(t, f, migrationList(revocation[2:]))
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{Schema: "organization_sessions",
		Version: 826, ValidationVersion: 827, PreviousConstraint: "session_revocations_purpose_check"})
	denied := nativeProviderDeletionService(t, x.start.start.enable.base, true)
	if _, err := denied.ApplyProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, issued.Completion.Binding.CommandID); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an operator without current deletion authority reached session storage", err)
	}

	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s
  WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuance',(SELECT to_jsonb(i) FROM organization_sessions.session_issuances i WHERE i.command_id=$3),
 'original_command',(SELECT to_jsonb(j) FROM identity.commands j WHERE j.command_id=$3),
 'original_claim',(SELECT to_jsonb(g) FROM identity.identity_command_id_claims g WHERE g.command_id=$3),
 'credential',(SELECT to_jsonb(c) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$4 AND c.credential_id=$5),
 'accounts',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.account_id) FROM identity.accounts a WHERE a.tenant_id=$1 AND a.user_id=$4),
 'account_credentials',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.credential_id) FROM identity.account_credentials m WHERE m.tenant_id=$1 AND m.user_id=$4),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$6),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$7),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$7),
 'terminal_events',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))`,
			exact.TenantID, exact.SessionID, x.binary, exact.UserID, exact.Authentication.CredentialID, profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("read durable siblings, original identity anchors and unacknowledged deletion consumers", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		after := readPreserved()
		defer clear(after)
		if !bytes.Equal(preserved, after) || x.calls != 1 {
			t.Fatal("bounded apply changed a sibling, family, original issuance/account anchor or provider deletion acknowledgement")
		}
		assertSiblingRetained()
	}
	for _, selection := range []struct {
		provider   sso.ProviderID
		generation uint64
		issuance   identity.CommandID
	}{
		{profile.ProviderID, deleted.Cascade.Generation + 1, issued.Completion.Binding.CommandID},
		{"another-provider", deleted.Cascade.Generation, issued.Completion.Binding.CommandID},
		{sibling.Profile.ProviderID, deleted.Cascade.Generation, sibling.Issuance},
		{profile.ProviderID, deleted.Cascade.Generation, sibling.Issuance},
		{profile.ProviderID, deleted.Cascade.Generation, identity.CommandID(x.started.TransactionID)},
	} {
		if _, err := applier.ApplyProviderDeletionSession(ctx, selection.provider, deleted.Cascade.CascadeID, selection.generation, selection.issuance); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("an unrelated generation, provider or non-issuance command selected target-session authority", err)
		}
		after := readTarget()
		intact := bytes.Equal(original, after)
		clear(after)
		if !intact {
			t.Fatal("denied session-consumer apply mutated the original target")
		}
		assertPreserved()
	}
	lossPool, fault := providerLossPool(t, f, ".session_revocations(tenant_id,command_id,purpose")
	lossy, err := ssopg.NewProviderService(lossPool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("use the same primary through the existing lost-acknowledgement fixture", err)
	}
	lossy, err = lossy.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal("bind lost-acknowledgement caller to the exact organization", err)
	}
	lost, err := nativeProviderDeletionService(t, lossy, false).ApplyProviderDeletionSession(
		ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Outcome != identity.CommitOutcomeUnknown || lost.Binding.CommandID != unknown.CommandID {
		t.Fatal("a lost final commit acknowledgement must not claim successful session revocation", err)
	}
	var originalReceipt identity.CommandResult
	var firstRetired []byte
	defer func() { clear(firstRetired) }()
	for attempt := range 2 {
		receipt, err := applier.ApplyProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
		if err != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil ||
			receipt.Feature.BeforeVersion != exact.Version || receipt.Feature.AfterVersion != exact.Version+1 ||
			receipt.Binding.ActorID != "owner" || receipt.Binding.UserID != "owner" || receipt.Binding.RecordID != exact.SessionID ||
			receipt.Binding.CommandID != unknown.CommandID {
			t.Fatal("apply and repeat the exact native provider-generation session cleanup", err)
		}
		current, err := store.Get(ctx, exact.TenantID, exact.SessionID)
		if err != nil || !current.Revoked || current.FamilyRevoked {
			t.Fatal("native consumer must durably revoke only the selected provider-derived session, not its family", err)
		}
		retired, err := current.Session.Bindings()
		if err != nil || retired.SessionID != exact.SessionID || retired.FamilyID != exact.FamilyID || retired.TenantID != exact.TenantID ||
			retired.UserID != exact.UserID || retired.Version != exact.Version || retired.Authentication != exact.Authentication {
			t.Fatal("native session mutation lost the original scope, version transition or authentication provenance", err)
		}
		var exactRevocation bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT s.state='revoked'
 AND (to_jsonb(s)-'state')=(($4::jsonb->'session')-'state')
 AND EXISTS(SELECT 1 FROM organization_sessions.session_revocations r
  WHERE r.tenant_id=s.tenant_id AND r.session_id=s.session_id AND r.user_id=s.user_id AND r.command_id=$3
  AND r.before_version=s.version AND r.after_version=s.version+1
  AND r.purpose='identity.sso.provider-deletion.session-revoke')
 AND (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.provider-deletion.session-revoke' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='session.revoked.v1')
 FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id=$2`,
			exact.TenantID, exact.SessionID, nativeSAMLRetirementIDBytes(t, string(receipt.Binding.CommandID)), original).Scan(&exactRevocation); err != nil || !exactRevocation {
			t.Fatal("retain the immutable original record and native owner's exact successor receipt", err)
		}
		terminal := readTarget()
		if attempt == 0 {
			originalReceipt, firstRetired = receipt, terminal
		} else {
			stable := bytes.Equal(firstRetired, terminal)
			clear(terminal)
			if !stable || receipt.Binding != originalReceipt.Binding {
				t.Fatal("replay repeated revocation or replaced its original committed command")
			}
		}
		assertPreserved()
	}
}
