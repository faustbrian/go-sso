//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestNativeProviderDeletionRetiresOnlyUnstartedSAMLLogin(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f := x.start.start.enable.f
	installNativeProviderDeletionHistory(t, f, false)
	start, err := identity.ParseCommandID(x.started.TransactionID)
	if err != nil {
		t.Fatal("read the original committed SAML start", err)
	}
	var callback, versionText string
	var original, originalRow []byte
	var pendingSAML bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT callback_command_id,provider_version::text,binding_envelope,to_jsonb(l),
 protocol='saml' AND completed_at IS NULL AND pkce_key_version IS NULL AND pkce_commitment IS NULL AND verifier_envelope IS NULL
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
		string(x.start.start.config.TenantID), string(start)).Scan(&callback, &versionText, &original, &originalRow, &pendingSAML); err != nil ||
		!pendingSAML || callback != x.callback || len(original) == 0 {
		t.Fatal("establish the exact pending SAML binding without PKCE or verifier custody", err)
	}
	defer clear(original)
	defer clear(originalRow)
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version == 0 {
		t.Fatal("read the original SAML provider revision", err)
	}
	var claimed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (
 SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`, x.binary).Scan(&claimed); err != nil || claimed {
		t.Fatal("the original SAML start already claimed its future callback", err)
	}
	if custody := nativeSAMLCallbackPendingCustody(t, x); custody != "issued:issued:0:true" {
		t.Fatal("the original SAML browser and callback grant are not pending and unused")
	}
	before := nativeSAMLCallbackSuccessCounts(t, x)
	admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
	provider := sso.ProviderID(x.started.ProviderID)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the exact native SAML provider deletion", err)
	}
	var originalRetained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(l)=$3::jsonb
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
		string(x.start.start.config.TenantID), string(start), originalRow).Scan(&originalRetained); err != nil || !originalRetained {
		t.Fatal("provider deletion changed the original pending SAML custody", err)
	}
	if err := admin.RetireReconciledProviderLogin(f.ctx, x.start.start.service, provider, deleted.Cascade.CascadeID, start); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("reconciled retirement accepted a SAML login with no callback claim", err)
	}
	retirer, ok := any(admin).(unstartedProviderLoginRetirer)
	if !ok {
		t.Fatal("native deletion has no operation for retiring unstarted SAML custody")
	}
	var firstRetiredRow []byte
	defer func() { clear(firstRetiredRow) }()
	for attempt := range 2 {
		if err := retirer.RetireUnstartedProviderLogin(f.ctx, x.start.start.service, provider, deleted.Cascade.CascadeID, start); err != nil {
			t.Fatal("retire and replay the original unstarted SAML login", err)
		}
		var retired, noOAuthCustody, originalCorrelation bool
		var retained, retiredRow []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completed_at IS NOT NULL,
 pkce_key_version IS NULL AND pkce_commitment IS NULL AND verifier_envelope IS NULL,
 (to_jsonb(l)-'completed_at'-'binding_envelope')=($3::jsonb-'completed_at'-'binding_envelope'),binding_envelope,to_jsonb(l)
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
			string(x.start.start.config.TenantID), string(start), originalRow).
			Scan(&retired, &noOAuthCustody, &originalCorrelation, &retained, &retiredRow); err != nil ||
			!retired || !noOAuthCustody || !originalCorrelation || len(retained) == 0 || bytes.Equal(retained, original) {
			t.Fatal("SAML retirement did not replace only executable custody while preserving correlation and absent PKCE/verifier", err)
		}
		clear(retained)
		if attempt == 0 {
			firstRetiredRow = retiredRow
		} else {
			unchanged := bytes.Equal(firstRetiredRow, retiredRow)
			clear(retiredRow)
			if !unchanged {
				t.Fatal("SAML retirement replay replaced the original terminal correlation")
			}
		}
		for range 2 {
			got, err := x.completion.SigninCallback(f.ctx, x.request)
			assertNativeSAMLCallbackWithholdsIssuance(t, got)
			if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted || x.calls != 0 ||
				nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != "issued:issued:0:false" {
				t.Fatal("retired SAML callback verified a response, consumed browser custody or produced replay/session effects", err)
			}
		}
	}
	var pendingConsumers, terminalEvents, retiredAudits, retiredEvents, callbackClaims, callbackCommands int
	var cascadePending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='pending',
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u
  WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-login.retire-unstarted' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_login.retired.v1'),
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$2),
 (SELECT count(*) FROM identity.commands WHERE command_id=$2)
 FROM sso_providers.provider_deletion_cascades c
 WHERE c.cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND c.generation=1`,
		string(deleted.Cascade.CascadeID), x.binary).
		Scan(&cascadePending, &pendingConsumers, &terminalEvents, &retiredAudits, &retiredEvents, &callbackClaims, &callbackCommands); err != nil ||
		!cascadePending || pendingConsumers != 9 || terminalEvents != 0 || retiredAudits != 1 || retiredEvents != 1 ||
		callbackClaims != 0 || callbackCommands != 0 {
		t.Fatal("SAML retirement did not preserve one audited event, an unclaimed callback, zero login effects and all pending deletion consumers", err)
	}
}
