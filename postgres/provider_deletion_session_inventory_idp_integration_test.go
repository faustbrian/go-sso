//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionSessionInventoryFindsOriginalIDPConfirmationIssuance(t *testing.T) {
	assertNativeSAMLIDPConfirmationJourney(t, false, func(x *nativeSAMLIDPAdmissionFixture, issued ssopg.ProviderLoginCallbackResult, verifications func() int) {
		f, ctx := x.enable.f, x.enable.f.ctx
		exact, err := issued.Issuance.Session.Bindings()
		if err != nil || issued.Completion.Validate() != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted ||
			issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || exact.Authentication.Proof.Method != "sso-saml" || verifications() != 1 {
			t.Fatal("establish genuine committed IdP confirmation issuance before discovery", err)
		}
		source, err := identity.ParseCommandID(issued.Completion.Binding.RecordID)
		if err != nil || source == issued.Completion.Binding.CommandID {
			t.Fatal("retain distinct original arrival source and completion issuance identifiers", err)
		}
		rawSource, err := base64.RawURLEncoding.Strict().DecodeString(string(source))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(rawSource)
		rawIssuance, err := base64.RawURLEncoding.Strict().DecodeString(string(issued.Completion.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(rawIssuance)
		var original bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM sso_providers.saml_idp_confirmations p
 JOIN identity.commands a ON a.tenant_id=p.tenant_id AND a.command_id=p.confirmation_id AND a.purpose='identity.sso.saml-idp-prepare'
 JOIN identity.commands j ON j.tenant_id=p.tenant_id AND j.command_id=p.completion_command_id AND j.purpose='identity.sso.saml-idp-init'
 JOIN organization_sessions.session_issuances i ON i.tenant_id=p.tenant_id AND i.command_id=j.command_id AND i.purpose=j.purpose
 JOIN organization_sessions.sessions s ON s.tenant_id=i.tenant_id AND s.session_id=i.session_id AND s.user_id=i.user_id AND s.family_id=i.family_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.confirmation_id=$4
 AND p.completion_command_id=$5 AND p.completed_at IS NOT NULL AND a.state='committed' AND j.state='committed'
 AND i.session_id=$6 AND i.family_id=$7 AND s.state='active' AND i.user_id=p.user_id)`,
			exact.TenantID, x.profile.OrganizationID, x.profile.ProviderID, rawSource, rawIssuance, exact.SessionID, exact.FamilyID).Scan(&original); err != nil || !original {
			t.Fatal("prove persisted original arrival, committed confirmation receipt and actual session issuance before candidate lookup", err)
		}
		installNativeProviderDeletionHistory(t, f, false)
		admin := nativeProviderDeletionService(t, x.enable.base, false)
		deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(x.profile.ProviderID), ExpectedVersion: x.profile.ProviderVersion})
		if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("admit the exact real pending provider deletion before inventory", err)
		}
		rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(rawCascade)
		readPreserved := func() []byte {
			t.Helper()
			var state []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'source',(SELECT to_jsonb(p) FROM sso_providers.saml_idp_confirmations p WHERE p.tenant_id=$1 AND p.confirmation_id=$2),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.tenant_id=$1),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$3),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$4),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$4),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a WHERE a.tenant_id=$1),
 'outbox',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM outbox_messages m))`,
				exact.TenantID, rawSource, x.profile.ProviderID, rawCascade).Scan(&state); err != nil {
				t.Fatal("read source, session and command custody before read-only IdP discovery", err)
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
				t.Fatal("IdP inventory changed source/session/receipt custody or contacted the provider")
			}
			var pending bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='identity/session' AND u.state='pending')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$1 AND c.generation=1`, rawCascade).Scan(&pending); err != nil || !pending {
				t.Fatal("IdP discovery acknowledged or completed the native deletion consumer", err)
			}
		}
		query := ssopg.ProviderDeletionSessionCandidateQuery{Source: ssopg.ProviderDeletionSessionIDP, Limit: 1}
		installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SAMLIDPVersion: 861})
		want := []ssopg.ProviderDeletionSessionCandidate{{SourceCommandID: source, IssuanceCommandID: issued.Completion.Binding.CommandID, State: ssopg.ProviderDeletionSessionIssued}}
		for range 2 {
			page, err := admin.ListProviderDeletionSessionCandidates(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
			if err != nil || !reflect.DeepEqual(page.Candidates, want) || page.NextAfter != "" {
				t.Fatal("discover the original IdP arrival source with its distinct committed session issuance", err)
			}
			assertPreserved()
		}
		afterSource := query
		afterSource.After = source
		if page, err := admin.ListProviderDeletionSessionCandidates(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, afterSource); err != nil || len(page.Candidates) != 0 || page.NextAfter != "" {
			t.Fatal("IdP keyset continuation did not exclusively consume the original arrival source", err)
		}
		assertPreserved()
		for _, scope := range []struct {
			provider   sso.ProviderID
			cascade    organization.CascadeID
			generation uint64
		}{
			{x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
			{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
			{x.profile.ProviderID, organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
		} {
			page, err := admin.ListProviderDeletionSessionCandidates(ctx, scope.provider, scope.cascade, scope.generation, query)
			if !errors.Is(err, sso.ErrForbidden) || len(page.Candidates) != 0 || page.NextAfter != "" {
				t.Fatal("wrong provider, cascade or generation disclosed IdP session candidates", err)
			}
			assertPreserved()
		}
		denied := nativeProviderDeletionService(t, x.enable.base, true)
		if page, err := denied.ListProviderDeletionSessionCandidates(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrForbidden) || len(page.Candidates) != 0 || page.NextAfter != "" {
			t.Fatal("inventory without current deletion authority disclosed the original IdP source or session issuance", err)
		}
		assertPreserved()

		settler, err := admin.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("explicitly select native IdP session settlement", err)
		}
		revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
			Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 394,
		}, Version: 862}).Load(ctx)
		if err != nil || len(revocations) != 3 {
			t.Fatal("load only the missing native one-session revocation journal", err)
		}
		installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
		installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
			Schema: "organization_sessions", Version: 863, ValidationVersion: 864, PreviousConstraint: "session_revocations_purpose_check",
		})
		settlement, err := (ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 865, SAMLIDPVersion: 866}).Load(ctx)
		if err != nil || len(settlement) != 2 {
			t.Fatal("load the actual base settlement and separately selected IdP retention migrations", err)
		}
		// The IdP journey deliberately hides SP storage. Restore its name only
		// while installing the base migration's SP retention guard.
		if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE sso_providers.fixture_unavailable_sp_logins RENAME TO login_transactions`); err != nil {
			t.Fatal("expose the existing SP table only for settlement migration installation", err)
		}
		installSAMLIDPStorage(t, f, migrationList(settlement[:1]))
		if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE sso_providers.login_transactions RENAME TO fixture_unavailable_sp_logins`); err != nil {
			t.Fatal("restore unavailable SP storage before IdP settlement", err)
		}
		settlementQuery := ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionIDP, Limit: 1}
		if result, err := settler.SettleProviderDeletionSessionBatch(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, settlementQuery); !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionSettlementResult{}) {
			t.Fatal("missing optional IdP retention must fail closed before any settlement effect", err)
		}
		assertPreserved()
		var noEffects bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_progress WHERE cascade_id=$1)
 AND NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_revocation_links WHERE cascade_id=$1)
 AND NOT EXISTS(SELECT 1 FROM organization_sessions.session_revocations WHERE tenant_id=$2)`, rawCascade, exact.TenantID).Scan(&noEffects); err != nil || !noEffects {
			t.Fatal("missing optional IdP retention wrote a checkpoint, revocation link or session revocation", err)
		}
		readSettlementPreserved := func() []byte {
			t.Helper()
			var state []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'source',(SELECT to_jsonb(p) FROM sso_providers.saml_idp_confirmations p WHERE p.tenant_id=$1 AND p.confirmation_id=$2),
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$3),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$4),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$5),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$5))`,
				exact.TenantID, rawSource, exact.SessionID, x.profile.ProviderID, rawCascade).Scan(&state); err != nil {
				t.Fatal("observe original IdP source, other sessions and pending deletion custody", err)
			}
			return state
		}
		settlementPreserved := readSettlementPreserved()
		defer clear(settlementPreserved)
		installSAMLIDPStorage(t, f, migrationList(settlement[1:]))
		result, err := settler.SettleProviderDeletionSessionBatch(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, settlementQuery)
		wantProgress := ssopg.ProviderDeletionSessionSettlementProgress{Revision: 1, SettledCount: 1, After: source, Exhausted: true}
		if err != nil || result.Progress != wantProgress || result.UnresolvedSource != "" || result.Checkpoint.Validate() != nil || result.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("settle the genuine original IdP source without an SP login owner", err)
		}
		store, err := sessionpg.NewRepository(f.pool, x.enable.config.Session)
		if err != nil {
			t.Fatal(err)
		}
		current, err := store.Get(ctx, exact.TenantID, exact.SessionID)
		currentBinding, bindingErr := current.Session.Bindings()
		if err != nil || bindingErr != nil || !current.Revoked || current.FamilyRevoked || currentBinding.Version != exact.Version {
			t.Fatal("IdP settlement must revoke exactly the confirmation-issued session, not its family", err)
		}
		assertSettled := func() {
			t.Helper()
			after := readSettlementPreserved()
			defer clear(after)
			if !bytes.Equal(settlementPreserved, after) || verifications() != 1 {
				t.Fatal("IdP settlement changed original source, other session authority or deletion acknowledgements")
			}
			var settled bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND bool_and(stream=2 AND revision=1 AND after_source=$2 AND settled_count=1 AND exhausted)
  FROM sso_providers.provider_deletion_session_progress WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session')
 AND (SELECT count(*)=1 FROM sso_providers.provider_deletion_session_revocation_links l
  JOIN organization_sessions.session_revocations r ON r.tenant_id=$3 AND r.command_id=l.revocation_command_id
  WHERE l.cascade_id=$1 AND l.generation=1 AND l.consumer_id='identity/session' AND l.issuance_command_id=$4
   AND r.session_id=$5 AND r.before_version=$6 AND r.after_version=$6+1 AND r.purpose='identity.sso.provider-deletion.session-revoke')
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$1 AND c.generation=1 AND c.state='pending'
  AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation))
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`,
				rawCascade, string(source), exact.TenantID, rawIssuance, exact.SessionID, exact.Version).Scan(&settled); err != nil || !settled {
				t.Fatal("retain exactly one durable exhausted IdP checkpoint and native revocation link, no SP checkpoint or deletion completion", err)
			}
		}
		assertSettled()
		reconstructed := nativeProviderDeletionService(t, x.enable.base, false)
		settler, err = reconstructed.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("reconstruct the native IdP settlement owner", err)
		}
		settlementQuery.ExpectedRevision = wantProgress.Revision
		beforeRepeat := readPreserved()
		defer clear(beforeRepeat)
		if repeated, err := settler.SettleProviderDeletionSessionBatch(ctx, x.profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, settlementQuery); err != nil || repeated.Progress != wantProgress || repeated.UnresolvedSource != "" {
			t.Fatal("reconstructed IdP settlement must resume its durable exhausted checkpoint", err)
		}
		afterRepeat := readPreserved()
		defer clear(afterRepeat)
		if !bytes.Equal(beforeRepeat, afterRepeat) {
			t.Fatal("repeating exhausted IdP settlement changed session, command, audit or event custody")
		}
		assertSettled()
	})
}
