//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func newProviderDisableSAMLBrowserFixture(t *testing.T) (providerLoginStartFixture, ssopg.ProviderDisableBrowserConfig) {
	t.Helper()
	x, selected := newProviderEnableSAMLBrowserFixture(t)
	enabled, err := providerEnableSAMLBrowserService(t, x, selected).ProviderEnable(x.f.ctx, providerEnableBrowserRequest(x))
	if err != nil || enabled.Provider.Protocol != "saml" || !enabled.Provider.Enabled || enabled.Provider.Version != 3 {
		t.Fatal("enable actual signing-backed SAML predecessor through the original browser", err)
	}
	browser := ssopg.ProviderDisableBrowserConfig{
		TenantID: selected.Browser.TenantID, OrganizationID: selected.Browser.OrganizationID, Network: selected.Browser.Network,
		Cookie: selected.Browser.Cookie, CSRF: selected.Browser.CSRF, CSRFKeys: selected.Browser.CSRFKeys, Authority: selected.DisableAuthority,
	}
	// The native disable assertion helpers need only the real activation and
	// provider selector; this fixture does not admit a login transaction.
	native := providerLoginStartFixture{enable: x, request: sso.SigninStartRequest{ProviderID: x.request.ProviderID}}
	return native, browser
}

func TestNativeProviderDisableSAMLBrowserPreservesExactCanonicalDisposition(t *testing.T) {
	for _, mode := range []sso.ActiveTransactionDispositionMode{sso.ActiveTransactionDrain, sso.ActiveTransactionRevoke} {
		t.Run(string(mode), func(t *testing.T) {
			x, browser := newProviderDisableSAMLBrowserFixture(t)
			f := x.enable.f
			request := nativeProviderDisableRequest(t, x, mode)
			service := providerDisableBrowserService(t, x, browser)
			before := nativeProviderDisableEffects(t, x)
			credential := nativeProviderDisableCredential(t, x)
			for _, sibling := range []func(context.Context, sso.ProviderDisableRequest) (sso.ProviderDisableResult, error){service.ProviderDisable, service.ProviderDisableOAuth2} {
				if out, err := sibling(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDisableResult{}) {
					t.Fatal("sibling browser protocol disabled the enabled SAML predecessor", err)
				}
			}
			out, err := service.ProviderDisableSAML(f.ctx, request)
			if err != nil || !out.Disabled || out.Deleted || out.ActiveTransactionCount != 0 || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" ||
				out.Completion.Binding.RecordID != request.ProviderID || out.Completion.Binding.SchemaID != "sso-static-saml-disable-v1" || out.Completion.Feature == nil || out.Completion.Feature.BeforeVersion != 3 || out.Completion.Feature.AfterVersion != 4 {
				t.Fatal("original browser did not commit the exact SAML disable successor", err)
			}
			assertProviderDisableState(t, x, false, "4")
			var storedMode, version, command string
			var count int
			if err = f.pool.Raw().QueryRow(f.ctx, `SELECT mode,provider_version::text,command_id,active_transaction_count FROM sso_providers.provider_login_dispositions WHERE provider_id=$1`, request.ProviderID).Scan(&storedMode, &version, &command, &count); err != nil || storedMode != string(mode) || version != "3" || command != string(out.Completion.Binding.CommandID) || count != 0 {
				t.Fatal("SAML browser disable lost the original durable disposition", err)
			}
			proof, err := x.enable.config.Organizations.GetDomainProof(f.ctx, organization.DomainProofKey(x.enable.proof))
			if err != nil || proof != x.enable.proof || !reflect.DeepEqual(credential, nativeProviderDisableCredential(t, x)) {
				t.Fatal("SAML browser shutdown changed domain proof or signing custody", err)
			}
			after := nativeProviderDisableEffects(t, x)
			if after.commands != before.commands+1 || after.mappings != before.mappings+1 || after.effects != before.effects+1 || after.dispositions != before.dispositions+1 || after.audits != before.audits+1 || after.events != before.events+1 {
				t.Fatal("SAML browser shutdown did not use exactly one canonical native effect set")
			}
			if recovered, err := providerDisableBrowserService(t, x, browser).ProviderDisableSAML(f.ctx, request); err != nil || !reflect.DeepEqual(recovered, out) {
				t.Fatal("restarted browser service did not recover original SAML disposition and receipt", err)
			}
			changedReason := request
			changedReason.Reason = "A different SAML shutdown reason"
			changedMode := request
			successorMode := sso.ActiveTransactionRevoke
			if mode == successorMode {
				successorMode = sso.ActiveTransactionDrain
			}
			changedMode.ActiveTransactionDisposition, err = sso.NewActiveTransactionDisposition(sso.ProviderID(request.ProviderID), request.ExpectedVersion, successorMode)
			if err != nil {
				t.Fatal(err)
			}
			for _, changed := range []sso.ProviderDisableRequest{changedReason, changedMode} {
				if denied, err := service.ProviderDisableSAML(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(denied, sso.ProviderDisableResult{}) {
					t.Fatal("changed SAML disable intent recovered the original canonical receipt", err)
				}
			}
			for _, sibling := range []func(context.Context, sso.ProviderDisableRequest) (sso.ProviderDisableResult, error){service.ProviderDisable, service.ProviderDisableOAuth2} {
				if denied, err := sibling(f.ctx, request); err == nil || !reflect.DeepEqual(denied, sso.ProviderDisableResult{}) {
					t.Fatal("sibling browser protocol recovered the canonical SAML disable result", err)
				}
			}
			if nativeProviderDisableEffects(t, x) != after {
				t.Fatal("SAML canonical recovery or conflict repeated native shutdown effects")
			}
		})
	}
}

func TestNativeProviderDisableSAMLBrowserRequiresCurrentOriginalCustody(t *testing.T) {
	x, browser := newProviderDisableSAMLBrowserFixture(t)
	f := x.enable.f
	request := nativeProviderDisableRequest(t, x, sso.ActiveTransactionDrain)
	before := nativeProviderDisableEffects(t, x)
	for _, boundary := range []string{"wrong-cookie", "missing-csrf", "wrong-csrf", "denied", "expired"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			switch boundary {
			case "wrong-cookie":
				candidate.Cookie = f.auth("org-test-other", "owner").Bearer
			case "missing-csrf":
				candidate.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				candidate.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			default:
				candidate.Authority = providerDisablePolicy{alter: func(e *ssopg.ProviderDisableAuthorizationEvidence) {
					if boundary == "denied" {
						e.Decision.Outcome = authorization.Deny
					} else {
						e.ValidUntil = e.Context.Request.Environment.Time
					}
				}}
			}
			if out, err := providerDisableBrowserService(t, x, candidate).ProviderDisableSAML(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderDisableResult{}) {
				t.Fatal("invalid original browser custody admitted or disclosed SAML shutdown", err)
			}
		})
	}
	if nativeProviderDisableEffects(t, x) != before {
		t.Fatal("invalid original custody retained successful SAML disable effects")
	}
	out, err := providerDisableBrowserService(t, x, browser).ProviderDisableSAML(f.ctx, request)
	if err != nil || !out.Disabled {
		t.Fatal(err)
	}
	after := nativeProviderDisableEffects(t, x)
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerDisableBrowserCSRF(f.ctx, x, browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if denied, err := providerDisableBrowserService(t, x, browser).ProviderDisableSAML(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderDisableResult{}) {
		t.Fatal("withdrawn original CSRF disclosed retained canonical SAML receipt", err)
	}
	browser.CSRF = currentToken
	if recovered, err := providerDisableBrowserService(t, x, browser).ProviderDisableSAML(f.ctx, request); err != nil || !reflect.DeepEqual(recovered, out) {
		t.Fatal("current original browser custody lost original SAML shutdown history", err)
	}
	browser.Authority = providerDisablePolicy{alter: func(e *ssopg.ProviderDisableAuthorizationEvidence) { e.Decision.Outcome = authorization.Deny }}
	if denied, err := providerDisableBrowserService(t, x, browser).ProviderDisableSAML(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(denied, sso.ProviderDisableResult{}) {
		t.Fatal("withdrawn current org:sso-write authority disclosed retained SAML result", err)
	}
	if nativeProviderDisableEffects(t, x) != after {
		t.Fatal("SAML recovery authority checks changed durable effects")
	}
}
