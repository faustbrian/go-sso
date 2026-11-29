//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestNativeProviderDeletionRetiresOnlyUnstartedOAuth2Login(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "success")
	f := x.start.enable.f
	installNativeProviderDeletionHistory(t, f, false)
	start, err := identity.ParseCommandID(x.startedID)
	if err != nil {
		t.Fatal("read the original committed OAuth2 login start", err)
	}
	original := nativeProviderLoginCustody(t, x.start.providerLoginStartFixture, start)
	t.Cleanup(func() {
		clear(original.stateDigest)
		clear(original.commitment)
		clear(original.binding)
		clear(original.verifier)
	})
	replayed, err := x.start.service.SigninStartOAuth2(f.ctx, x.start.request, x.start.browser)
	query, queryErr := url.ParseQuery(x.request.RawQuery)
	if err != nil || queryErr != nil || replayed.TransactionID != x.startedID || replayed.Protocol != "oauth2" ||
		replayed.Completion.Outcome != identity.CommitOutcomeCommitted || replayed.RedirectURI.Query().Has("nonce") ||
		replayed.RedirectURI.Query().Get("state") != query.Get("state") || len(query.Get("state")) != 43 ||
		replayed.RedirectURI.Query().Get("code_challenge_method") != "S256" || len(replayed.RedirectURI.Query().Get("code_challenge")) != 43 ||
		!reflect.DeepEqual(nativeProviderLoginCustody(t, x.start.providerLoginStartFixture, start), original) {
		t.Fatal("restart did not recover the exact original OAuth2 state and S256 custody without an OIDC nonce", err, queryErr)
	}
	var callback, versionText string
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT callback_command_id,provider_version::text,
 completed_at IS NULL AND verifier_envelope IS NOT NULL AND protocol='oauth2'
 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND start_command_id=$2`,
		string(x.start.config.TenantID), string(start)).Scan(&callback, &versionText, &pending); err != nil || !pending {
		t.Fatal("establish unused OAuth2 browser execution custody", err)
	}
	if _, err := identity.ParseCommandID(callback); err != nil || callback == string(start) {
		t.Fatal("read the distinct original OAuth2 callback command", err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version != x.start.profile.ProviderVersion {
		t.Fatal("read the original OAuth2 provider revision", err)
	}
	assertUnclaimed := func() {
		t.Helper()
		var claimed bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (SELECT 1 FROM identity.identity_command_id_claims
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64'))`, callback).Scan(&claimed); err != nil || claimed {
			t.Fatal("local retirement or denied callback claimed the original OAuth2 callback command", err)
		}
	}
	assertUnclaimed()
	before := nativeOAuth2JourneySuccessEffects(t, x)
	admin := nativeProviderDeletionService(t, x.start.providers, false)
	provider := x.start.profile.ProviderID
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the exact OAuth2 provider deletion before retiring login custody", err)
	}
	assertPendingDeletion := func() {
		t.Helper()
		var tombstoned bool
		var consumers, pendingConsumers, terminalEvents int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 NOT p.enabled AND p.protocol='oauth2' AND p.metadata_version=$4 AND p.deletion_cascade_id=c.cascade_id AND c.state='pending',
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3
 AND c.cascade_id=decode(translate($5,'-_','+/')||'==','base64')`,
			string(x.start.config.TenantID), string(x.start.profile.OrganizationID), string(provider), version+1, string(deleted.Cascade.CascadeID)).
			Scan(&tombstoned, &consumers, &pendingConsumers, &terminalEvents); err != nil || !tombstoned || consumers != 9 || pendingConsumers != 9 || terminalEvents != 0 {
			t.Fatal("local OAuth2 retirement changed the exact tombstone or acknowledged pending provider cleanup", err)
		}
	}
	assertPendingDeletion()
	if !reflect.DeepEqual(nativeProviderLoginCustody(t, x.start.providerLoginStartFixture, start), original) {
		t.Fatal("provider deletion admission replaced the original executable OAuth2 custody")
	}
	retirer, ok := any(admin).(unstartedProviderLoginRetirer)
	if !ok {
		t.Fatal("native deletion has no operation for retiring unstarted OAuth2 login custody")
	}
	var firstTerminal []byte
	t.Cleanup(func() { clear(firstTerminal) })
	for attempt := range 2 {
		if err := retirer.RetireUnstartedProviderLogin(f.ctx, x.start.service, provider, deleted.Cascade.CascadeID, start); err != nil {
			t.Fatal("retire and replay the original unstarted OAuth2 login", err)
		}
		var retired, verifierAbsent, originalCorrelation bool
		var retained []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT completed_at IS NOT NULL,verifier_envelope IS NULL,
 callback_command_id=$3 AND protocol='oauth2' AND state_digest=$4 AND pkce_commitment=$5 AND issued_at=$6 AND expires_at=$7,binding_envelope
 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND start_command_id=$2`,
			string(x.start.config.TenantID), string(start), callback, original.stateDigest, original.commitment, original.issued, original.expires).
			Scan(&retired, &verifierAbsent, &originalCorrelation, &retained); err != nil || !retired || !verifierAbsent || !originalCorrelation ||
			len(retained) == 0 || bytes.Equal(retained, original.binding) {
			t.Fatal("OAuth2 retirement did not replace executable custody while retaining the exact original correlation", err)
		}
		if attempt == 0 {
			firstTerminal = bytes.Clone(retained)
		} else if !bytes.Equal(firstTerminal, retained) {
			t.Fatal("repeated OAuth2 retirement replaced its original terminal binding")
		}
		clear(retained)
		got, err := x.completion.SigninCallbackOAuth2(f.ctx, x.request)
		assertNativeOAuth2JourneyNoDisclosure(t, got)
		if !errors.Is(err, sso.ErrForbidden) || got.Completion.Outcome == identity.CommitOutcomeCommitted ||
			x.posts.Load() != 0 || x.identities.Load() != 0 || x.revokes.Load() != 0 || x.refreshes.Load() != 0 ||
			nativeOAuth2JourneySuccessEffects(t, x) != before {
			t.Fatal("retired OAuth2 callback reached the provider, issued a session, deposited tokens or ceased to deny", err)
		}
		assertUnclaimed()
		assertPendingDeletion()
		var retiredAudits, retiredEvents, issuedSessions int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider-login.retire-unstarted' AND subject_id=$1 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_login.retired.v1'),
 (SELECT count(*) FROM organization_sessions.session_issuances WHERE purpose='identity.sso.oauth-callback')`, string(start)).
			Scan(&retiredAudits, &retiredEvents, &issuedSessions); err != nil || retiredAudits != 1 || retiredEvents != 1 || issuedSessions != 0 {
			t.Fatal("OAuth2 retirement replay did not retain one audit and event without a callback session issuance", err)
		}
	}
}
