//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerRegistrationBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error)

func (f providerRegistrationBrowserPolicyFunc) ObserveProviderRegistrationAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func providerRegistrationBrowserOwner(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
	decision, err := (fixturePolicy{}).Decide(ctx, dc)
	if dc.Request.Action != "org:sso-write" {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderRegistrationAuthorizationEvidence{Context: dc.Clone(), Decision: decision, ActorAuthorizationVersion: epoch, ValidUntil: dc.Request.Environment.Time.Add(20 * time.Second)}, err
}

func newProviderRegistrationBrowserFixture(t *testing.T) (*orgFixture, ssopg.ProviderServiceConfig, ssopg.ProviderRegistrationBrowserConfig, ssopg.ProviderRegistrationBrowserRequest) {
	t.Helper()
	f, _, config := newProviderFixtureWithUpdates(t, false, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	native := providerRequest(t, "https://browser-register.example.com", "browser-register-original")
	key, err := session.NewCSRFKey(1, []byte("provider-register-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderRegistrationBrowserConfig{TenantID: "org-test-basic", OrganizationID: native.OrganizationID, Network: "127.0.0.1",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key}, Authority: providerRegistrationBrowserPolicyFunc(providerRegistrationBrowserOwner)}
	request := ssopg.ProviderRegistrationBrowserRequest{Issuer: native.Issuer, StaticMetadata: native.StaticMetadata, Domains: []string{"example.com", "second.example.com"}, Mapping: native.Mapping, Key: native.IdempotencyKey}
	return f, config, browser, request
}

func providerRegistrationBrowserService(t *testing.T, f *orgFixture, c ssopg.ProviderServiceConfig, b ssopg.ProviderRegistrationBrowserConfig) *ssopg.ProviderRegistrationBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderRegistrationBrowserService(f.pool, c, b)
	if err != nil {
		t.Fatal("select original browser registration authority", err)
	}
	return service
}

type providerRegistrationBrowserEffects struct{ keys, commands, providers, effects, audits, events int }

func providerRegistrationBrowserEffectCounts(t *testing.T, f *orgFixture) providerRegistrationBrowserEffects {
	t.Helper()
	var counts providerRegistrationBrowserEffects
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.register-oidc'),(SELECT count(*) FROM sso_providers.providers),(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.register-oidc' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_registered.v1')`).Scan(&counts.keys, &counts.commands, &counts.providers, &counts.effects, &counts.audits, &counts.events)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func assertProviderRegistrationBrowserEffectOnce(t *testing.T, before, after providerRegistrationBrowserEffects) {
	t.Helper()
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.providers != before.providers+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("browser registration did not retain exactly one native keyed effect set")
	}
}

func TestNativeProviderRegistrationBrowserCommitsExactOriginalStaticIntent(t *testing.T) {
	f, config, browser, request := newProviderRegistrationBrowserFixture(t)
	before := providerRegistrationBrowserEffectCounts(t, f)
	out, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.Binding.CommandID == "" || out.Completion.Binding.CorrelationID != string(out.Completion.Binding.CommandID) || out.Provider.ID == "" || out.Provider.Version != 1 || out.Provider.Protocol != "oidc" || out.Provider.Enabled || len(out.Provider.VerifiedDomains) != 0 || out.Provider.MappingVersion != 1 || out.VerificationRequirementCount != 2 {
		t.Fatal("original browser did not commit safe disabled static OIDC v1", err)
	}
	after := providerRegistrationBrowserEffectCounts(t, f)
	assertProviderRegistrationBrowserEffectOnce(t, before, after)
	replay, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, out) {
		t.Fatal("reconstructed browser owner lost original command and requirements", err)
	}
	for _, boundary := range []string{"domains", "endpoint", "mapping"} {
		t.Run(boundary, func(t *testing.T) {
			changed := request
			switch boundary {
			case "domains":
				changed.Domains = []string{"other.example.com"}
			case "endpoint":
				metadata, err := request.StaticMetadata.Spec()
				if err != nil {
					t.Fatal(err)
				}
				metadata.AuthorizationEndpoint = "https://browser-register.example.com/other-authorize"
				changed.StaticMetadata, err = sso.NewOIDCStaticMetadata(metadata)
				if err != nil {
					t.Fatal(err)
				}
			case "mapping":
				var err error
				changed.Mapping, err = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 2, SubjectClaim: "sub"})
				if err != nil {
					t.Fatal(err)
				}
			}
			if rejected, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOidcResult{}) {
				t.Fatal("changed canonical browser metadata reused original registration", err)
			}
		})
	}
	if providerRegistrationBrowserEffectCounts(t, f) != after {
		t.Fatal("browser replay or changed input repeated registration effects")
	}
}

func TestNativeProviderRegistrationBrowserConcurrentOriginalRetainsOneCommand(t *testing.T) {
	f, config, browser, request := newProviderRegistrationBrowserFixture(t)
	before := providerRegistrationBrowserEffectCounts(t, f)
	const callers = 2
	var results [callers]sso.ProviderRegisterOidcResult
	var failures [callers]error
	var services [callers]*ssopg.ProviderRegistrationBrowserService
	for i := range callers {
		services[i] = providerRegistrationBrowserService(t, f, config, browser)
	}
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := range callers {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			results[i], failures[i] = services[i].ProviderRegisterOidc(f.ctx, request)
		}()
	}
	close(start)
	done.Wait()
	var original sso.ProviderRegisterOidcResult
	for i, out := range results {
		if failures[i] == nil && out.Completion.Outcome == identity.CommitOutcomeCommitted {
			original = out
		}
	}
	if original.Provider.ID == "" {
		t.Fatal("concurrent original browser registration had no committed outcome")
	}
	recovered, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
	if err != nil || !reflect.DeepEqual(recovered, original) {
		t.Fatal("concurrent original failed exact native reconciliation", err)
	}
	assertProviderRegistrationBrowserEffectOnce(t, before, providerRegistrationBrowserEffectCounts(t, f))
}

func TestNativeProviderRegistrationBrowserRequiresCurrentOriginalCustody(t *testing.T) {
	f, config, browser, request := newProviderRegistrationBrowserFixture(t)
	before := providerRegistrationBrowserEffectCounts(t, f)
	for _, boundary := range []string{"missing-csrf", "wrong-csrf", "organization", "tenant", "denied", "expired-policy", "epoch", "context"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := browser
			switch boundary {
			case "missing-csrf":
				candidate.CSRF = session.CSRFToken{}
			case "wrong-csrf":
				var err error
				candidate.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "organization":
				candidate.OrganizationID = "other-organization"
			case "tenant":
				candidate.TenantID = "other-tenant"
			default:
				candidate.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
					e, err := browser.Authority.ObserveProviderRegistrationAuthorization(ctx, dc, epoch)
					switch boundary {
					case "denied":
						e.Decision.Outcome = authorization.Deny
					case "expired-policy":
						e.ValidUntil = dc.Request.Environment.Time
					case "epoch":
						e.ActorAuthorizationVersion++
					case "context":
						e.Context.Request.Resource.ID = "other-organization"
					}
					return e, err
				})
			}
			if out, err := providerRegistrationBrowserService(t, f, config, candidate).ProviderRegisterOidc(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) {
				t.Fatal("unconfirmed current original custody admitted registration", err)
			}
		})
	}
	if providerRegistrationBrowserEffectCounts(t, f) != before {
		t.Fatal("denied browser admission retained registration effects")
	}
}

func TestNativeProviderRegistrationBrowserFencesChangedPrimaryCustody(t *testing.T) {
	for _, boundary := range []string{"csrf", "session", "epoch", "membership"} {
		t.Run(boundary, func(t *testing.T) {
			f, config, browser, request := newProviderRegistrationBrowserFixture(t)
			original := browser.Authority
			var once sync.Once
			browser.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
				e, err := original.ObserveProviderRegistrationAuthorization(ctx, dc, epoch)
				if err != nil {
					return e, err
				}
				once.Do(func() {
					switch boundary {
					case "csrf":
						var token session.CSRFToken
						token, err = session.NewCSRFToken()
						if err == nil {
							err = providerUpdateBrowserCSRF(ctx, f, browser.CSRFKeys[0], token)
						}
					case "session":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id='org-test-basic' AND session_id='session-owner'`)
					case "epoch":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id='org-test-basic' AND policy_namespace='users' AND subject_id='owner'`)
					case "membership":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id='org-test-basic' AND user_id='owner'`)
					}
				})
				return e, err
			})
			out, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
			if err == nil || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) {
				t.Fatal("changed primary original custody passed native registration fences", err)
			}
			effects := providerRegistrationBrowserEffectCounts(t, f)
			if effects.providers != 0 || effects.effects != 0 || effects.audits != 0 || effects.events != 0 {
				t.Fatal("withdrawn primary authority retained successful registration effects")
			}
		})
	}
}

func TestNativeProviderRegistrationBrowserCurrentDisclosureAndUnknownRecovery(t *testing.T) {
	for _, outcome := range []string{"committed", "unknown"} {
		for _, disclosure := range []string{"allowed", "denied"} {
			t.Run(outcome+"/"+disclosure, func(t *testing.T) {
				f, config, browser, request := newProviderRegistrationBrowserFixture(t)
				before := providerRegistrationBrowserEffectCounts(t, f)
				original := browser.Authority
				var observations atomic.Int32
				browser.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
					e, err := original.ObserveProviderRegistrationAuthorization(ctx, dc, epoch)
					if observations.Add(1) == 2 && disclosure == "denied" {
						e.Decision.Outcome = authorization.Deny
					}
					return e, err
				})
				pool := f.pool
				var fault *providerCommitFault
				if outcome == "unknown" {
					pool, fault = providerLossPool(t, f, "INSERT INTO sso_providers.providers")
				}
				service, err := ssopg.NewProviderRegistrationBrowserService(pool, config, browser)
				if err != nil {
					t.Fatal(err)
				}
				out, err := service.ProviderRegisterOidc(f.ctx, request)
				var unknown identity.UnknownCommitError
				if outcome == "unknown" && !fault.lost.Load() {
					t.Fatal("fixture did not lose actual registration commit acknowledgement", err)
				}
				if disclosure == "denied" {
					if !errors.Is(err, sso.ErrForbidden) || errors.As(err, &unknown) || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) {
						t.Fatal("withdrawn current authority disclosed registration receipt or correlation", err)
					}
				} else if outcome == "unknown" {
					if !errors.As(err, &unknown) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Provider.ID != "" || unknown.CommandID == "" {
						t.Fatal("currently authorized unknown registration lost original correlation", err)
					}
				} else if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Provider.ID == "" {
					t.Fatal("currently authorized registration lost known committed result", err)
				}
				after := providerRegistrationBrowserEffectCounts(t, f)
				assertProviderRegistrationBrowserEffectOnce(t, before, after)
				browser.Authority = original
				recovered, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
				if err != nil || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || recovered.Provider.ID == "" || recovered.Provider.Enabled || recovered.VerificationRequirementCount != 2 || (unknown.CommandID != "" && recovered.Completion.Binding.CommandID != unknown.CommandID) || providerRegistrationBrowserEffectCounts(t, f) != after {
					t.Fatal("current original-key registration recovery repeated effects or lost original receipt", err)
				}
			})
		}
	}
}

func TestNativeProviderRegistrationBrowserPendingOriginalDoesNotReexecute(t *testing.T) {
	f, config, browser, request := newProviderRegistrationBrowserFixture(t)
	before := providerRegistrationBrowserEffectCounts(t, f)
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.providers")
	fault.beforeCommit.Store(true)
	service, err := ssopg.NewProviderRegistrationBrowserService(pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ProviderRegisterOidc(f.ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Provider.ID != "" {
		t.Fatal("fixture did not retain an actual uncommitted original registration", err)
	}
	if out.Completion.Binding.CommandID != unknown.CommandID || out.Completion.Binding.OperationID != "identity.sso.provider.register-oidc" || out.Completion.Feature == nil {
		t.Fatal("uncommitted registration lost the exact original native feature binding")
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(unknown.CommandID))
	if err != nil || len(id) != 16 {
		t.Fatal("native original command ID was not canonical 16-byte correlation")
	}
	type journalSnapshot struct {
		state, generation string
		lease             time.Time
		live, pending     bool
	}
	observeJournal := func() journalSnapshot {
		t.Helper()
		var snapshot journalSnapshot
		err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,generation::text,lease_until,lease_until>clock_timestamp(),result_version IS NULL AND result IS NULL AND terminal_class IS NULL AND command_plan IS NOT NULL AND preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(out.Completion.Binding.TenantID), out.Completion.Binding.OperationID).Scan(&snapshot.state, &snapshot.generation, &snapshot.lease, &snapshot.live, &snapshot.pending)
		if err != nil || snapshot.state != "pending" || snapshot.generation == "" || !snapshot.live || !snapshot.pending {
			t.Fatal("fixture did not retain an attached active pending original journal", err)
		}
		return snapshot
	}
	originalJournal := observeJournal()
	after := providerRegistrationBrowserEffectCounts(t, f)
	if after.keys != before.keys+1 || after.commands != before.commands+1 || after.providers != before.providers || after.effects != before.effects || after.audits != before.audits || after.events != before.events {
		t.Fatal("lost precommit registration did not roll back its complete effect set")
	}
	retry, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request)
	if err != nil || retry.Completion.Outcome != identity.CommitOutcomeInProgress || retry.Completion.Binding != out.Completion.Binding || retry.Completion.Feature == nil || retry.Completion.Feature.Operation != out.Completion.Feature.Operation || retry.Completion.RetryAfter <= 0 || retry.Completion.RetryAfter > config.Coordinator.LeaseDuration || !reflect.DeepEqual(retry.Provider, sso.Provider{}) || retry.VerificationRequirementCount != 0 {
		t.Fatal("active original retry did not return its exact bounded pending observation", err)
	}
	retainedJournal := observeJournal()
	if retainedJournal.state != originalJournal.state || retainedJournal.generation != originalJournal.generation || !retainedJournal.lease.Equal(originalJournal.lease) {
		t.Fatal("pending original observation changed journal generation or renewed its lease")
	}
	if providerRegistrationBrowserEffectCounts(t, f) != after {
		t.Fatal("pending original-key retry repeated registration work")
	}
}

func TestNativeProviderRegistrationBrowserReplayRechecksOriginalCSRFAndAuthority(t *testing.T) {
	f, config, browser, request := newProviderRegistrationBrowserFixture(t)
	service := providerRegistrationBrowserService(t, f, config, browser)
	out, err := service.ProviderRegisterOidc(f.ctx, request)
	if err != nil || out.Provider.ID == "" {
		t.Fatal(err)
	}
	after := providerRegistrationBrowserEffectCounts(t, f)
	currentToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, browser.CSRFKeys[0], currentToken); err != nil {
		t.Fatal(err)
	}
	if rejected, err := service.ProviderRegisterOidc(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOidcResult{}) {
		t.Fatal("withdrawn original CSRF disclosed retained registration", err)
	}
	browser.CSRF = currentToken
	if recovered, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request); err != nil || !reflect.DeepEqual(recovered, out) {
		t.Fatal("current original session failed to recover exact registration", err)
	}
	browser.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
		e, err := providerRegistrationBrowserOwner(ctx, dc, epoch)
		e.Decision.Outcome = authorization.Deny
		return e, err
	})
	if rejected, err := providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOidcResult{}) {
		t.Fatal("withdrawn current registration policy disclosed retained result", err)
	}
	if providerRegistrationBrowserEffectCounts(t, f) != after {
		t.Fatal("current disclosure checks repeated registration effects")
	}
}
