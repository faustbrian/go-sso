//go:build integration

package postgres_test

import (
	"errors"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// The trusted native callback fixture exercises the PostgreSQL lifecycle and
// replay boundary; its synthetic verifier is not signed SAML wire proof.
func TestNativeSAMLCallbackDrainCompletesOriginalOnceAndKeepsStartsDisabled(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	commitNativeSAMLCallbackDisable(t, x, sso.ActiveTransactionDrain)
	f := x.start.start.enable.f
	before := nativeSAMLCallbackSuccessCounts(t, x)
	assertNativeSAMLCallbackStartsDisabled(t, x)

	got, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted ||
		got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed || x.calls != 1 ||
		got.RedirectURI != x.start.request.SuccessCallback.String() {
		t.Fatal("exact acknowledged SAML predecessor did not complete through native drain", err)
	}
	bearer, err := got.Issuance.Token.Reveal()
	if err != nil || bearer == "" {
		t.Fatal("committed drained callback withheld its original bearer", err)
	}
	csrf, err := got.CSRF.Reveal()
	if err != nil || csrf == "" {
		t.Fatal("committed drained callback withheld its session-bound CSRF", err)
	}
	assertNativeSAMLCallbackCommit(t, x, got, bearer, csrf)
	after := nativeSAMLCallbackSuccessCounts(t, x)
	want := before
	for index, delta := range [6]int{1, 1, 1, 2, 1, 1} {
		want[index] += delta
	}
	if after != want {
		t.Fatalf("drained callback did not commit one session, family, issuance, replay pair, audit and event: want %v, got %v", want, after)
	}
	loginAfter := nativeProviderLoginCounts(t, x.start.start)
	repeated, _ := x.completion.SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, repeated)
	if x.calls != 1 || nativeSAMLCallbackSuccessCounts(t, x) != after ||
		nativeProviderLoginCounts(t, x.start.start) != loginAfter {
		t.Fatal("exact drained callback retry repeated verification or a durable success effect")
	}
	assertNativeSAMLCallbackCommit(t, x, got, bearer, csrf)
	assertNativeSAMLCallbackStartsDisabled(t, x)
}

func TestNativeSAMLCallbackRevokeDeniesOriginalWithoutCommittingSuccess(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	commitNativeSAMLCallbackDisable(t, x, sso.ActiveTransactionRevoke)
	assertNativeSAMLCallbackDispositionDenied(t, x)
	if x.calls != 0 {
		t.Fatal("revoked SAML predecessor reached the protocol verifier")
	}
	assertNativeSAMLCallbackStartsDisabled(t, x)
}

func TestNativeSAMLCallbackDrainDoesNotRestoreRemovedMemberAuthority(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	commitNativeSAMLCallbackDisable(t, x, sso.ActiveTransactionDrain)
	nativeCallbackJourneyExec(t, x.start.start, `UPDATE organization.memberships SET state='removed'
WHERE tenant_id=$1 AND organization_id=$2 AND user_id='owner'`,
		string(x.start.start.config.TenantID), string(x.start.profiles[0].OrganizationID))
	assertNativeSAMLCallbackDispositionDenied(t, x)
}

func TestNativeSAMLCallbackRechecksRevocationAfterVerification(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f := x.start.start.enable.f
	before := nativeSAMLCallbackSuccessCounts(t, x)
	pending := nativeSAMLCallbackPendingCustody(t, x)
	x.onVerified = func() { commitNativeSAMLCallbackDisable(t, x, sso.ActiveTransactionRevoke) }
	got, err := x.completion.SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, got)
	if err == nil || x.calls != 1 || got.Completion.Outcome == identity.CommitOutcomeCommitted ||
		nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != pending {
		t.Fatal("callback admitted before revocation escaped its final disposition fence", err)
	}
}

func commitNativeSAMLCallbackDisable(t *testing.T, x *nativeSAMLCallbackFixture, mode sso.ActiveTransactionDispositionMode) {
	t.Helper()
	profile := x.start.profiles[0]
	disposition, err := sso.NewActiveTransactionDisposition(profile.ProviderID, profile.ProviderVersion, mode)
	if err != nil {
		t.Fatal(err)
	}
	f := x.start.start.enable.f
	got, err := x.start.start.enable.service.ProviderDisableSAML(f.ctx, sso.ProviderDisableRequest{
		ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion,
		Reason:                       "Stop new SAML starts while disposing the acknowledged original callback",
		ActiveTransactionDisposition: disposition,
	})
	if err != nil || !got.Disabled || got.Deleted || got.ActiveTransactionCount != 1 ||
		got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Completion.Feature == nil ||
		got.Completion.Feature.BeforeVersion != profile.ProviderVersion || got.Completion.Feature.AfterVersion != profile.ProviderVersion+1 {
		t.Fatal("genuine native SAML disable did not retain the one pending original predecessor", err)
	}
	var exact bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(
SELECT 1 FROM sso_providers.providers p JOIN sso_providers.provider_login_dispositions d
USING(tenant_id,organization_id,provider_id)
WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
AND p.metadata_version=$4::numeric+1 AND d.provider_version=$4::numeric AND d.mode=$5
AND d.command_id=$6 AND d.active_transaction_count=1)`,
		string(x.start.start.config.TenantID), string(profile.OrganizationID), string(profile.ProviderID),
		profile.ProviderVersion, string(mode), string(got.Completion.Binding.CommandID)).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("native SAML disposition lost its exact disabled successor, predecessor or original command", err)
	}
}

func assertNativeSAMLCallbackStartsDisabled(t *testing.T, x *nativeSAMLCallbackFixture) {
	t.Helper()
	before := nativeProviderLoginCounts(t, x.start.start)
	signatures := len(x.start.inputs)
	got, err := x.start.start.service.SigninStartSAML(x.start.start.enable.f.ctx, x.start.request, x.start.start.browser)
	if !errors.Is(err, sso.ErrForbidden) || got.TransactionID != "" || got.RedirectURI != (url.URL{}) ||
		len(x.start.inputs) != signatures {
		t.Fatal("native SAML disposition reopened signed starts on the disabled provider", err)
	}
	after := nativeProviderLoginCounts(t, x.start.start)
	if after.transactions != before.transactions || after.capabilities != before.capabilities || after.events != before.events {
		t.Fatal("disabled SAML start created another transaction, capability or lifecycle effect")
	}
}

func assertNativeSAMLCallbackDispositionDenied(t *testing.T, x *nativeSAMLCallbackFixture) {
	t.Helper()
	f := x.start.start.enable.f
	before := nativeSAMLCallbackSuccessCounts(t, x)
	custody := nativeSAMLCallbackPendingCustody(t, x)
	for range 2 {
		got, err := x.completion.SigninCallback(f.ctx, x.request)
		assertNativeSAMLCallbackWithholdsIssuance(t, got)
		if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted ||
			nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != custody {
			t.Fatal("denied SAML predecessor committed success or consumed original browser/capability custody", err)
		}
		var pending, committed bool
		err = f.pool.Raw().QueryRow(f.ctx, `SELECT l.completed_at IS NULL,
EXISTS(SELECT 1 FROM identity.commands c WHERE c.tenant_id=l.tenant_id AND c.command_id=$2
AND c.purpose='identity.sso.saml-acs' AND c.state='committed')
FROM sso_providers.login_transactions l WHERE l.start_command_id=$1`, x.started.TransactionID, x.binary).Scan(&pending, &committed)
		if err != nil || !pending || committed {
			t.Fatal("denied SAML predecessor retained a committed callback or terminalized the original transaction", err)
		}
	}
}
