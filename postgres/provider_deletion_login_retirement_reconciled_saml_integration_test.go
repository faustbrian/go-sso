//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type reconciledProviderLoginRetirer interface {
	RetireReconciledProviderLogin(context.Context, *ssopg.ProviderLoginService, sso.ProviderID, organization.CascadeID, identity.CommandID) error
}

func TestNativeProviderDeletionRetiresTerminallyReconciledSAMLLogin(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f := x.start.start.enable.f
	tenant := string(x.start.start.config.TenantID)
	installNativeProviderDeletionHistory(t, f, false)
	start, err := identity.ParseCommandID(x.started.TransactionID)
	if err != nil {
		t.Fatal("read the original committed SAML start", err)
	}
	var versionText string
	var original, originalRow []byte
	var pendingSAML bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT provider_version::text,binding_envelope,to_jsonb(l),
 protocol='saml' AND callback_command_id=$3 AND completed_at IS NULL
 AND pkce_key_version IS NULL AND pkce_commitment IS NULL AND verifier_envelope IS NULL
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
		tenant, string(start), x.callback).Scan(&versionText, &original, &originalRow, &pendingSAML); err != nil || !pendingSAML || len(original) == 0 {
		t.Fatal("establish the exact pending encrypted SAML continuation", err)
	}
	defer clear(original)
	defer clear(originalRow)
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version == 0 {
		t.Fatal("read the original SAML provider revision", err)
	}
	before := nativeSAMLCallbackSuccessCounts(t, x)
	if nativeSAMLCallbackPendingCustody(t, x) != "issued:issued:0:true" {
		t.Fatal("the original SAML browser and grant are not pending and unused")
	}

	// Match the scoped Work failure in provider_login_saml_callback_integration_test.go.
	// The sequence proves issuance was reached even though its transaction rolled back.
	nativeCallbackJourneyExec(t, x.start.start, `CREATE SEQUENCE organization_sessions.fixture_saml_issuance_attempts`)
	nativeCallbackJourneyExec(t, x.start.start, `CREATE FUNCTION organization_sessions.fixture_saml_issuance_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.tenant_id::text=TG_ARGV[0] AND encode(NEW.command_id,'hex')=TG_ARGV[1] AND NEW.purpose='identity.sso.saml-acs' THEN
  PERFORM nextval('organization_sessions.fixture_saml_issuance_attempts');
  RAISE EXCEPTION USING ERRCODE='P0001', MESSAGE='fixture refuses exact SAML session issuance';
 END IF;
 RETURN NEW;
END $$`)
	var trigger string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT format('CREATE TRIGGER fixture_saml_issuance_failure BEFORE INSERT ON organization_sessions.session_issuances FOR EACH ROW EXECUTE FUNCTION organization_sessions.fixture_saml_issuance_failure(%L,%L)',$1::text,encode($2::bytea,'hex'))`, tenant, x.binary).Scan(&trigger); err != nil {
		t.Fatal("bind session failure to the exact original SAML callback", err)
	}
	nativeCallbackJourneyExec(t, x.start.start, trigger)
	failed, callbackErr := x.completion.SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, failed)
	var reachedIssuance, reconciled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT is_called FROM organization_sessions.fixture_saml_issuance_attempts),
 j.state='aborted' AND j.result_version=1 AND j.result IS NOT NULL
 AND j.terminal_class='dependency-failure' AND j.terminal_at IS NOT NULL
 AND j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND NOT g.retired AND g.tenant_id=j.tenant_id AND g.purpose=j.purpose
 AND c.state='released' AND c.uses=0
 FROM identity.commands j
 JOIN identity.identity_command_id_claims g ON g.command_id=j.command_id
 JOIN public.capability_identity_one_use c ON c.tenant_id=j.tenant_id AND c.purpose=j.purpose
 AND c.origin_command_id=$3 AND c.command_id=$4
 WHERE j.tenant_id=$1 AND j.command_id=$2 AND j.purpose='identity.sso.saml-acs'`,
		tenant, x.binary, string(start), x.callback).Scan(&reachedIssuance, &reconciled); err != nil || !reachedIssuance || !reconciled || callbackErr == nil ||
		failed.Completion.Outcome != identity.CommitOutcomeNotCommitted || string(failed.Completion.Binding.CommandID) != x.callback || x.calls != 1 ||
		nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != "issued:released:0:true" {
		t.Fatal("real failed SAML Work did not reconcile to terminal known noncommit with the exact unused grant released", err, callbackErr)
	}

	readReconciled := func() []byte {
		t.Helper()
		var retained []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object('claim',to_jsonb(g),'command',to_jsonb(j),'grant',to_jsonb(c))
 FROM identity.commands j JOIN identity.identity_command_id_claims g ON g.command_id=j.command_id
 JOIN public.capability_identity_one_use c ON c.tenant_id=j.tenant_id AND c.purpose=j.purpose AND c.command_id=$3
 WHERE j.tenant_id=$1 AND j.command_id=$2 AND j.purpose='identity.sso.saml-acs'`, tenant, x.binary, x.callback).Scan(&retained); err != nil {
			t.Fatal("read the exact reconciled callback claim, receipt and released grant", err)
		}
		return retained
	}
	reconciledBefore := readReconciled()
	defer clear(reconciledBefore)
	admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
	provider := sso.ProviderID(x.started.ProviderID)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the exact native SAML provider deletion", err)
	}
	unstarted, ok := any(admin).(unstartedProviderLoginRetirer)
	if !ok {
		t.Fatal("native deletion has no unstarted login retirement operation")
	}
	if err := unstarted.RetireUnstartedProviderLogin(f.ctx, x.start.start.service, provider, deleted.Cascade.CascadeID, start); err == nil {
		t.Fatal("unstarted retirement accepted an already claimed and terminally reconciled SAML callback")
	}
	var originalRetained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(l)=$3::jsonb FROM sso_providers.login_transactions l
 WHERE tenant_id=$1 AND start_command_id=$2`, tenant, string(start), originalRow).Scan(&originalRetained); err != nil || !originalRetained {
		t.Fatal("failed Work, provider deletion or refused unstarted retirement changed the original pending SAML row", err)
	}
	reconciledAfterRefusal := readReconciled()
	unchanged := bytes.Equal(reconciledBefore, reconciledAfterRefusal)
	clear(reconciledAfterRefusal)
	if !unchanged || nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != "issued:released:0:true" {
		t.Fatal("deletion or refused unstarted retirement changed reconciled callback ownership, grant or browser custody")
	}
	observer, ok := any(admin).(providerDeletionSessionNonIssuanceObserver)
	if !ok {
		t.Fatal("native deletion has no exact read-only session non-issuance observation")
	}
	query := ssopg.ProviderDeletionSessionNonIssuanceQuery{
		Source: ssopg.ProviderDeletionSessionSP, SourceCommandID: start, Login: x.start.start.service,
	}
	if nonIssued, err := observer.ObserveProviderDeletionSessionNonIssuance(f.ctx, provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); err != nil || nonIssued {
		t.Fatal("terminal callback noncommit alone must not prove retirement of executable SAML custody", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(l)=$3::jsonb FROM sso_providers.login_transactions l
 WHERE tenant_id=$1 AND start_command_id=$2`, tenant, string(start), originalRow).Scan(&originalRetained); err != nil || !originalRetained {
		t.Fatal("non-issuance observation retired or changed the original reconciled SAML custody", err)
	}
	retirer, ok := any(admin).(reconciledProviderLoginRetirer)
	if !ok {
		t.Fatal("native deletion has no operation for retiring terminally reconciled SAML custody")
	}
	var firstRetiredRow []byte
	defer func() { clear(firstRetiredRow) }()
	for attempt := range 2 {
		if err := retirer.RetireReconciledProviderLogin(f.ctx, x.start.start.service, provider, deleted.Cascade.CascadeID, start); err != nil {
			t.Fatal("retire and replay the original terminally reconciled SAML login", err)
		}
		var retired, originalCorrelation bool
		var retained, retiredRow []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completed_at IS NOT NULL,
 (to_jsonb(l)-'completed_at'-'binding_envelope')=($3::jsonb-'completed_at'-'binding_envelope'),binding_envelope,to_jsonb(l)
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
			tenant, string(start), originalRow).Scan(&retired, &originalCorrelation, &retained, &retiredRow); err != nil ||
			!retired || !originalCorrelation || len(retained) == 0 || bytes.Equal(retained, original) {
			t.Fatal("reconciled SAML retirement did not replace only executable custody with terminal correlation", err)
		}
		clear(retained)
		if attempt == 0 {
			firstRetiredRow = retiredRow
		} else {
			unchanged := bytes.Equal(firstRetiredRow, retiredRow)
			clear(retiredRow)
			if !unchanged {
				t.Fatal("reconciled SAML retirement replay replaced the original terminal correlation")
			}
		}
		if nonIssued, err := observer.ObserveProviderDeletionSessionNonIssuance(f.ctx, provider, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); err != nil || !nonIssued {
			t.Fatal("genuine reconciled SAML retirement must prove exact original session non-issuance", err)
		}
		var originalRetirementRetained bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(l)=$3::jsonb FROM sso_providers.login_transactions l
 WHERE tenant_id=$1 AND start_command_id=$2`, tenant, string(start), firstRetiredRow).Scan(&originalRetirementRetained); err != nil || !originalRetirementRetained {
			t.Fatal("non-issuance observation changed the original terminal SAML correlation", err)
		}
		got, err := x.completion.SigninCallback(f.ctx, x.request)
		assertNativeSAMLCallbackWithholdsIssuance(t, got)
		if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted || x.calls != 1 ||
			nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != "issued:released:0:false" {
			t.Fatal("retired reconciled SAML callback repeated verification, consumed browser custody or minted session/replay effects", err)
		}
		reconciledAfter := readReconciled()
		unchanged := bytes.Equal(reconciledBefore, reconciledAfter)
		clear(reconciledAfter)
		if !unchanged {
			t.Fatal("deletion, retirement or callback replay changed the original reconciled claim, receipt or released grant")
		}
	}
	var cascadePending bool
	var pendingConsumers, terminalEvents, retirementEvents, reconciledAudits, unstartedAudits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='pending',
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
	 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_login.retired.v1'),
	 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-login.retire-reconciled' AND outcome=1),
	 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-login.retire-unstarted' AND outcome=1)
 FROM sso_providers.provider_deletion_cascades c
 WHERE c.cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND c.generation=1`, string(deleted.Cascade.CascadeID)).
		Scan(&cascadePending, &pendingConsumers, &terminalEvents, &retirementEvents, &reconciledAudits, &unstartedAudits); err != nil ||
		!cascadePending || pendingConsumers != 9 || terminalEvents != 0 || retirementEvents != 1 || reconciledAudits != 1 || unstartedAudits != 0 {
		t.Fatal("local reconciled SAML retirement did not retain one event and all pending provider deletion consumers", err)
	}
}
