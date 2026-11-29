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

type unstartedProviderLoginRetirer interface {
	RetireUnstartedProviderLogin(context.Context, *ssopg.ProviderLoginService, sso.ProviderID, organization.CascadeID, identity.CommandID) error
}

func TestNativeProviderDeletionRetiresOnlyUnstartedLogin(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "success")
	f := x.start.enable.f
	installNativeProviderDeletionHistory(t, f, true)
	start, err := identity.ParseCommandID(x.started.TransactionID)
	if err != nil {
		t.Fatal("read original committed login start", err)
	}
	var callback, versionText string
	var original []byte
	var hasVerifier bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT callback_command_id,provider_version::text,binding_envelope,verifier_envelope IS NOT NULL
 FROM sso_providers.login_transactions WHERE start_command_id=$1 AND completed_at IS NULL`, string(start)).
		Scan(&callback, &versionText, &original, &hasVerifier); err != nil || !hasVerifier || len(original) == 0 {
		t.Fatal("establish unused browser execution custody", err)
	}
	t.Cleanup(func() { clear(original) })
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version == 0 {
		t.Fatal("read original provider revision", err)
	}
	var claimed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (SELECT 1 FROM identity.identity_command_id_claims
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64'))`, callback).Scan(&claimed); err != nil || claimed {
		t.Fatal("a login start must not claim its future callback command", err)
	}
	admin := nativeProviderDeletionService(t, x.start.enable.base, false)
	provider := sso.ProviderID(x.started.ProviderID)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the exact provider deletion before retiring login custody", err)
	}
	retirer, ok := any(admin).(unstartedProviderLoginRetirer)
	if !ok {
		t.Fatal("native deletion has no operation for retiring unstarted login custody")
	}
	for range 2 {
		if err := retirer.RetireUnstartedProviderLogin(f.ctx, x.start.service, provider, deleted.Cascade.CascadeID, start); err != nil {
			t.Fatal("retire and replay the original unstarted login", err)
		}
	}
	var retired, verifierAbsent bool
	var retained []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completed_at IS NOT NULL,verifier_envelope IS NULL,binding_envelope
 FROM sso_providers.login_transactions WHERE start_command_id=$1`, string(start)).Scan(&retired, &verifierAbsent, &retained); err != nil ||
		!retired || !verifierAbsent || len(retained) == 0 || bytes.Equal(retained, original) {
		t.Fatal("retirement did not replace executable login custody", err)
	}
	clear(retained)
	if _, err := x.completion.SigninCallback(f.ctx, x.request); !errors.Is(err, sso.ErrForbidden) || x.posts.Load() != 0 {
		t.Fatal("a retired callback reached the provider or ceased to deny", err)
	}
	var pendingConsumers, terminalEvents, retiredAudits, retiredEvents, tokenSets, issuedSessions int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-login.retire-unstarted' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_login.retired.v1'),
 (SELECT count(*) FROM sso_providers.provider_login_token_sets),
 (SELECT count(*) FROM organization_sessions.session_issuances WHERE purpose='identity.sso.oidc-callback')`).
		Scan(&pendingConsumers, &terminalEvents, &retiredAudits, &retiredEvents, &tokenSets, &issuedSessions); err != nil ||
		pendingConsumers != 9 || terminalEvents != 0 || retiredAudits != 1 || retiredEvents != 1 || tokenSets != 0 || issuedSessions != 0 {
		t.Fatal("local retirement did not preserve one audited event, zero login effects, and pending provider cleanup", err)
	}
}
