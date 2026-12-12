//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"sync"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type providerDisableBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderDisableAuthorizationEvidence, error)

func (f providerDisableBrowserPolicyFunc) ObserveProviderDisableAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func providerDisableBrowserCSRF(ctx context.Context, x providerLoginStartFixture, key session.CSRFKey, token session.CSRFToken) error {
	state, err := token.Digest(key, session.CSRFBinding{TenantID: x.enable.proof.TenantID, SessionID: "session-owner", SessionVersion: 1})
	if err != nil {
		return err
	}
	projection, err := state.Bindings()
	if err != nil {
		return err
	}
	wire, err := json.Marshal(projection)
	if err != nil {
		return err
	}
	_, err = x.enable.f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET record=record || jsonb_build_object('Schema',2,'CSRF',$1::jsonb) WHERE tenant_id=$2 AND session_id='session-owner'`, wire, string(x.enable.proof.TenantID))
	return err
}

func newProviderDisableBrowserFixture(t *testing.T, protocol string) (providerLoginStartFixture, ssopg.ProviderDisableBrowserConfig, sso.ProviderDisableRequest) {
	t.Helper()
	var x providerLoginStartFixture
	if protocol == "oauth2" {
		x = newProviderOAuthLoginStartFixture(t).providerLoginStartFixture
	} else {
		x = newProviderLoginStartFixture(t)
	}
	f := x.enable.f
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := (sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 350}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := append(append(migrationList{}, f.history...), loaded...)
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("install original browser session CSRF custody", err)
	}
	f.history = history
	key, err := session.NewCSRFKey(1, []byte("provider-disable-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerDisableBrowserCSRF(f.ctx, x, key, token); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderDisableBrowserConfig{TenantID: x.enable.proof.TenantID, OrganizationID: string(x.enable.proof.OrganizationID), Network: "127.0.0.1",
		Cookie: f.auth(string(x.enable.proof.TenantID), "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key}, Authority: providerDisablePolicy{}}
	return x, browser, nativeProviderDisableRequest(t, x, sso.ActiveTransactionDrain)
}

func providerDisableBrowserService(t *testing.T, x providerLoginStartFixture, b ssopg.ProviderDisableBrowserConfig) *ssopg.ProviderDisableBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderDisableBrowserService(x.enable.f.pool, x.enable.config, b)
	if err != nil {
		t.Fatal("select current browser disable authority", err)
	}
	return service
}

func providerDisableBrowserCall(ctx context.Context, service *ssopg.ProviderDisableBrowserService, protocol string, request sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	if protocol == "oauth2" {
		return service.ProviderDisableOAuth2(ctx, request)
	}
	return service.ProviderDisable(ctx, request)
}

func providerDisableBrowserSignin(ctx context.Context, x providerLoginStartFixture, protocol string, request sso.SigninStartRequest) (sso.SigninStartResult, error) {
	if protocol == "oauth2" {
		return x.service.SigninStartOAuth2(ctx, request, x.browser)
	}
	return x.service.SigninStart(ctx, request, x.browser)
}

func TestNativeProviderDisableBrowserCommitsExactDispositionAndOriginalRecovery(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2"} {
		for _, mode := range []sso.ActiveTransactionDispositionMode{sso.ActiveTransactionDrain, sso.ActiveTransactionRevoke} {
			t.Run(protocol+"/"+string(mode), func(t *testing.T) {
				x, browser, request := newProviderDisableBrowserFixture(t, protocol)
				f := x.enable.f
				var err error
				request.ActiveTransactionDisposition, err = sso.NewActiveTransactionDisposition(sso.ProviderID(request.ProviderID), request.ExpectedVersion, mode)
				if err != nil {
					t.Fatal(err)
				}
				started, err := providerDisableBrowserSignin(f.ctx, x, protocol, x.request)
				if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || started.TransactionID == "" {
					t.Fatal("admit actual protocol-bound login before browser disable", err)
				}
				before := nativeProviderDisableEffects(t, x)
				credential := nativeProviderDisableCredential(t, x)
				service := providerDisableBrowserService(t, x, browser)
				out, err := providerDisableBrowserCall(f.ctx, service, protocol, request)
				if err != nil || !out.Disabled || out.Deleted || out.ActiveTransactionCount != 1 || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" || out.Completion.Binding.RecordID != request.ProviderID || out.Completion.Feature == nil || out.Completion.Feature.BeforeVersion != 3 || out.Completion.Feature.AfterVersion != 4 {
					t.Fatal("browser disable did not commit exact original disposition", err)
				}
				assertProviderDisableState(t, x, false, "4")
				if !reflect.DeepEqual(credential, nativeProviderDisableCredential(t, x)) {
					t.Fatal("browser disable changed installed encrypted credential")
				}
				proof, err := x.enable.config.Organizations.GetDomainProof(f.ctx, organization.DomainProofKey(x.enable.proof))
				if err != nil || proof != x.enable.proof {
					t.Fatal("browser disable changed organization domain proof", err)
				}
				var storedMode, predecessor, command string
				var count int
				if err = f.pool.Raw().QueryRow(f.ctx, `SELECT mode,provider_version::text,command_id,active_transaction_count FROM sso_providers.provider_login_dispositions WHERE provider_id=$1`, request.ProviderID).Scan(&storedMode, &predecessor, &command, &count); err != nil || storedMode != string(mode) || predecessor != "3" || command != string(out.Completion.Binding.CommandID) || count != 1 {
					t.Fatal("browser disposition lost original predecessor, count or mode", err)
				}
				after := nativeProviderDisableEffects(t, x)
				if after.commands != before.commands+1 || after.mappings != before.mappings+1 || after.effects != before.effects+1 || after.dispositions != before.dispositions+1 || after.audits != before.audits+1 || after.events != before.events+1 {
					t.Fatal("browser repeat did not produce exactly one native effect set")
				}
				newStart := x.request
				newStart.CommandID = commandID(t)
				newStart.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("browser-disable-denies-new-start"))
				if err != nil {
					t.Fatal(err)
				}
				loginBefore := nativeProviderLoginCounts(t, x)
				if denied, err := providerDisableBrowserSignin(f.ctx, x, protocol, newStart); !errors.Is(err, sso.ErrForbidden) || denied.TransactionID != "" || denied.RedirectURI != (url.URL{}) {
					t.Fatal("browser-disabled provider admitted a new sign-in", err)
				}
				loginAfter := nativeProviderLoginCounts(t, x)
				if loginAfter.transactions != loginBefore.transactions || loginAfter.capabilities != loginBefore.capabilities || loginAfter.events != loginBefore.events {
					t.Fatal("browser-disabled provider created new login authority")
				}
				if _, err = f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.login_transactions SET completed_at=clock_timestamp(),verifier_envelope=NULL WHERE start_command_id=$1`, started.TransactionID); err != nil {
					t.Fatal(err)
				}
				replayed, err := providerDisableBrowserCall(f.ctx, providerDisableBrowserService(t, x, browser), protocol, request)
				if err != nil || !reflect.DeepEqual(out, replayed) {
					t.Fatal("browser restart lost original command, response or historical active count", err)
				}
				changed := request
				changed.Reason = "A different disable intent"
				changedMode := request
				otherMode := sso.ActiveTransactionDrain
				if mode == otherMode {
					otherMode = sso.ActiveTransactionRevoke
				}
				changedMode.ActiveTransactionDisposition, err = sso.NewActiveTransactionDisposition(sso.ProviderID(request.ProviderID), request.ExpectedVersion, otherMode)
				if err != nil {
					t.Fatal(err)
				}
				for _, conflict := range []sso.ProviderDisableRequest{changed, changedMode} {
					if rejected, err := providerDisableBrowserCall(f.ctx, service, protocol, conflict); !errors.Is(err, sso.ErrConflict) || rejected.Disabled || rejected.ActiveTransactionCount != 0 {
						t.Fatal("changed repeat intent acquired original success", err)
					}
				}
				other := "oauth2"
				if protocol == other {
					other = "oidc"
				}
				if rejected, err := providerDisableBrowserCall(f.ctx, service, other, request); err == nil || rejected.Disabled || rejected.ActiveTransactionCount != 0 {
					t.Fatal("other protocol recovered original disable receipt", err)
				}
				if nativeProviderDisableEffects(t, x) != after {
					t.Fatal("browser recovery repeated lifecycle effects")
				}
			})
		}
	}
}

func TestNativeProviderDisableBrowserRequiresCurrentOriginalCustody(t *testing.T) {
	x, browser, request := newProviderDisableBrowserFixture(t, "oidc")
	f := x.enable.f
	before := nativeProviderDisableEffects(t, x)
	for _, boundary := range []string{"missing-csrf", "wrong-csrf", "foreign-organization", "denied", "expired", "epoch", "context"} {
		t.Run(boundary, func(t *testing.T) {
			b := browser
			switch boundary {
			case "missing-csrf":
				b.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				b.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-organization":
				b.OrganizationID = "foreign-organization"
			default:
				b.Authority = providerDisablePolicy{alter: func(e *ssopg.ProviderDisableAuthorizationEvidence) {
					switch boundary {
					case "denied":
						e.Decision.Outcome = authorization.Deny
					case "expired":
						e.ValidUntil = e.Context.Request.Environment.Time
					case "epoch":
						e.ActorAuthorizationVersion++
					case "context":
						e.Context.Request.Resource.ID = "another-organization"
					}
				}}
			}
			out, err := providerDisableBrowserService(t, x, b).ProviderDisable(f.ctx, request)
			if err == nil || out.Disabled || out.Deleted || out.ActiveTransactionCount != 0 || out.Completion.Binding.CommandID != "" {
				t.Fatal("invalid current browser authority admitted or disclosed disablement", err)
			}
		})
	}
	if nativeProviderDisableEffects(t, x) != before {
		t.Fatal("rejected browser admission retained disable effects")
	}
	service := providerDisableBrowserService(t, x, browser)
	out, err := service.ProviderDisable(f.ctx, request)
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
	if denied, err := service.ProviderDisable(f.ctx, request); err == nil || denied.Disabled || denied.Completion.Binding.CommandID != "" {
		t.Fatal("withdrawn original CSRF disclosed retained receipt", err)
	}
	browser.CSRF = currentToken
	if recovered, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request); err != nil || !reflect.DeepEqual(out, recovered) {
		t.Fatal("current original session failed to recover original receipt", err)
	}
	browser.Authority = providerDisablePolicy{alter: func(e *ssopg.ProviderDisableAuthorizationEvidence) { e.Decision.Outcome = authorization.Deny }}
	if denied, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request); err == nil || denied.Disabled || denied.ActiveTransactionCount != 0 {
		t.Fatal("withdrawn current owner disclosed retained receipt", err)
	}
	if nativeProviderDisableEffects(t, x) != after {
		t.Fatal("browser authority rechecks changed durable disable effects")
	}
}

func TestNativeProviderDisableBrowserFencesChangedPrimaryCustody(t *testing.T) {
	for _, boundary := range []string{"csrf", "session", "actor-authorization", "organization"} {
		t.Run(boundary, func(t *testing.T) {
			x, browser, request := newProviderDisableBrowserFixture(t, "oidc")
			f := x.enable.f
			original := browser.Authority
			var once sync.Once
			browser.Authority = providerDisableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
				evidence, err := original.ObserveProviderDisableAuthorization(ctx, dc, epoch)
				if err != nil {
					return evidence, err
				}
				once.Do(func() {
					switch boundary {
					case "csrf":
						var token session.CSRFToken
						token, err = session.NewCSRFToken()
						if err == nil {
							err = providerDisableBrowserCSRF(ctx, x, browser.CSRFKeys[0], token)
						}
					case "session":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id='session-owner'`, string(browser.TenantID))
					case "actor-authorization":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1 AND policy_namespace='users' AND subject_id='owner'`, string(browser.TenantID))
					case "organization":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND user_id='owner'`, string(browser.TenantID))
					}
				})
				return evidence, err
			})
			out, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request)
			if err == nil || out.Disabled || out.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("changed primary browser authority passed native write fence", err)
			}
			assertProviderDisableState(t, x, true, "3")
			if effects := nativeProviderDisableEffects(t, x); effects.dispositions != 0 || effects.events != 0 {
				t.Fatal("withdrawn browser authority retained successful disable effects")
			}
		})
	}
}

func TestNativeProviderDisableBrowserRecoversOriginalUnknownOutcome(t *testing.T) {
	x, browser, request := newProviderDisableBrowserFixture(t, "oidc")
	f := x.enable.f
	nativeProviderDisableStart(t, x, 1)
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.provider_login_dispositions")
	service, err := ssopg.NewProviderDisableBrowserService(pool, x.enable.config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderDisable(f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.As(err, &unknown) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Disabled || out.ActiveTransactionCount != 0 || unknown.CommandID == "" {
		t.Fatal("fixture did not retain original unknown browser attempt", err)
	}
	after := nativeProviderDisableEffects(t, x)
	recovered, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request)
	if err != nil || !recovered.Disabled || recovered.ActiveTransactionCount != 1 || recovered.Completion.Binding.CommandID != unknown.CommandID || recovered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("browser retry did not recover exact original unknown outcome", err)
	}
	if nativeProviderDisableEffects(t, x) != after {
		t.Fatal("unknown-outcome browser recovery repeated native effects")
	}
}

func TestNativeProviderDisableBrowserRejectsIncompleteSelectionAndCancelledCall(t *testing.T) {
	x, browser, request := newProviderDisableBrowserFixture(t, "oidc")
	for _, boundary := range []string{"no-owner", "nil-owner", "no-keys", "zero-key", "duplicate-key", "too-many-keys"} {
		t.Run(boundary, func(t *testing.T) {
			b := browser
			switch boundary {
			case "no-owner":
				b.Authority = nil
			case "nil-owner":
				var owner *providerDisablePolicy
				b.Authority = owner
			case "no-keys":
				b.CSRFKeys = nil
			case "zero-key":
				b.CSRFKeys = []session.CSRFKey{{}}
			case "duplicate-key":
				b.CSRFKeys = []session.CSRFKey{browser.CSRFKeys[0], browser.CSRFKeys[0]}
			case "too-many-keys":
				b.CSRFKeys = make([]session.CSRFKey, 5)
			}
			if service, err := ssopg.NewProviderDisableBrowserService(x.enable.f.pool, x.enable.config, b); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
				t.Fatal("incomplete browser selection acquired disable service", err)
			}
		})
	}
	before := nativeProviderDisableEffects(t, x)
	ctx, cancel := context.WithCancel(x.enable.f.ctx)
	cancel()
	service := providerDisableBrowserService(t, x, browser)
	if out, err := service.ProviderDisable(ctx, request); !errors.Is(err, context.Canceled) || out.Disabled || out.Completion.Binding.CommandID != "" {
		t.Fatal("cancelled browser call admitted disablement", err)
	}
	if out, err := service.ProviderDisable(nil, request); !errors.Is(err, sso.ErrInvalidInput) || out.Disabled {
		t.Fatal("nil browser context admitted disablement", err)
	}
	if nativeProviderDisableEffects(t, x) != before {
		t.Fatal("invalid browser selection or cancellation changed native effects")
	}
}

func TestNativeProviderDisableBrowserRetainsKnownCommitOnDisclosureDenial(t *testing.T) {
	x, browser, request := newProviderDisableBrowserFixture(t, "oidc")
	f := x.enable.f
	nativeProviderDisableStart(t, x, 1)
	owner := browser.Authority
	observations := 0
	browser.Authority = providerDisableBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
		evidence, err := owner.ObserveProviderDisableAuthorization(ctx, dc, epoch)
		observations++
		if observations > 1 {
			evidence.Decision.Outcome = authorization.Deny
		}
		return evidence, err
	})
	out, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request)
	if !errors.Is(err, sso.ErrForbidden) || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Disabled || out.Deleted || out.ActiveTransactionCount != 0 {
		t.Fatal("browser disclosure denial hid known commit or disclosed receipt", err)
	}
	assertProviderDisableState(t, x, false, "4")
	after := nativeProviderDisableEffects(t, x)
	browser.Authority = owner
	recovered, err := providerDisableBrowserService(t, x, browser).ProviderDisable(f.ctx, request)
	if err != nil || !recovered.Disabled || recovered.ActiveTransactionCount != 1 || recovered.Completion.Binding != out.Completion.Binding || nativeProviderDisableEffects(t, x) != after {
		t.Fatal("current original browser failed to recover undisclosed known commit", err)
	}
}
