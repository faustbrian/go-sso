//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerUpdateBrowserPolicyFunc func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error)

func (f providerUpdateBrowserPolicyFunc) ObserveProviderUpdateAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	return f(ctx, dc, epoch)
}

func providerUpdateBrowserCSRF(ctx context.Context, f *orgFixture, key session.CSRFKey, token session.CSRFToken) error {
	state, err := token.Digest(key, session.CSRFBinding{TenantID: "org-test-basic", SessionID: "session-owner", SessionVersion: 1})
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
	_, err = f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET record=record || jsonb_build_object('Schema',2,'CSRF',$1::jsonb) WHERE tenant_id='org-test-basic' AND session_id='session-owner'`, wire)
	return err
}

func newProviderUpdateBrowserFixture(t *testing.T, protocol string) (*orgFixture, *ssopg.ProviderService, ssopg.ProviderServiceConfig, ssopg.ProviderUpdateBrowserConfig, ssopg.ProviderUpdateBrowserRequest) {
	t.Helper()
	f, base, config := newProviderFixtureWithUpdates(t, false, sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	var native sso.ProviderUpdateRequest
	if protocol == "oauth2" {
		installOAuthProviderCredentialHistory(t, f)
		var err error
		base, err = base.WithOAuthRegistration()
		if err != nil {
			t.Fatal(err)
		}
		r := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
		created, err := base.ProviderRegisterOauth(f.ctx, r)
		if err != nil {
			t.Fatal("register disabled OAuth2 browser fixture", err)
		}
		native = oauthProviderUpdateRequest(t, r, created.Provider.ID, 1, 3, "browser-update-original")
	} else if protocol == "saml" {
		installSAMLProviderCredentialHistory(t, f)
		registrar, err := base.WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
		if err != nil {
			t.Fatal(err)
		}
		created, err := registrar.ProviderRegisterSaml(f.ctx, providerSAMLRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV"))
		if err != nil {
			t.Fatal("register disabled SAML browser fixture", err)
		}
		native = samlProviderUpdateRequest(t, created.Provider.ID, 1, 4, "https://idp.example.com/saml/browser-redirect?tenant=enterprise", "name_id", "browser-update-original")
	} else {
		installProviderUpdates(t, f)
		r := providerRequest(t, "https://browser-update.example.com", "browser-update-registration")
		created, err := base.ProviderRegisterOidc(f.ctx, r)
		if err != nil {
			t.Fatal("register disabled OIDC browser fixture", err)
		}
		native = providerUpdateRequest(t, r, created.Provider.ID, 1, "browser-update-original")
	}
	key, err := session.NewCSRFKey(1, []byte("provider-update-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal("select original cookie session custody", err)
	}
	browser := ssopg.ProviderUpdateBrowserConfig{TenantID: "org-test-basic", Network: "127.0.0.1", OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Authority: providerUpdateOwner(t, time.Now().UTC().Add(time.Hour))}
	request := ssopg.ProviderUpdateBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: native.ExpectedVersion,
		Configuration: native.Configuration, Mapping: native.Mapping, Key: native.IdempotencyKey}
	return f, base, config, browser, request
}

func TestNativeProviderUpdateBrowserRetainsOriginalCommandAndResponse(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2"} {
		t.Run(protocol, func(t *testing.T) {
			f, _, config, browser, request := newProviderUpdateBrowserFixture(t, protocol)
			selectService := func() *ssopg.ProviderUpdateBrowserService {
				t.Helper()
				service, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
				if err != nil {
					t.Fatal(err)
				}
				return service
			}
			created, err := selectService().ProviderUpdate(f.ctx, request)
			if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Completion.Binding.CommandID == "" ||
				created.Completion.Binding.CorrelationID != string(created.Completion.Binding.CommandID) || created.Completion.Binding.OperationID != "identity.sso.provider.update" ||
				created.Provider.ID != request.ProviderID || created.Provider.Protocol != protocol || created.Provider.Version != 2 || created.Provider.Enabled {
				t.Fatal("command-free browser update did not commit exact disabled successor", created.Completion.Outcome, err)
			}
			retry, err := selectService().ProviderUpdate(f.ctx, request)
			if err != nil || !reflect.DeepEqual(retry, created) {
				t.Fatal("restarted browser service did not recover original command and response", err)
			}
			changed := request
			changed.ExpectedVersion++
			if out, err := selectService().ProviderUpdate(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
				t.Fatal("changed browser intent reused retained command", err)
			}
			var keys, commands, effects, audits, events int
			if err = f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.update'),(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_updated.v1')`).Scan(&keys, &commands, &effects, &audits, &events); err != nil || keys != 2 || commands != 1 || effects != 2 || audits != 1 || events != 1 {
				t.Fatal("browser update double-admitted keys or repeated native effects", keys, commands, effects, audits, events, err)
			}
		})
	}
}

func TestNativeProviderUpdateBrowserRequiresOriginalCookieCSRFAuthority(t *testing.T) {
	f, base, config, browser, request := newProviderUpdateBrowserFixture(t, "oidc")
	selectService := func(b ssopg.ProviderUpdateBrowserConfig) *ssopg.ProviderUpdateBrowserService {
		t.Helper()
		service, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, b)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	for _, mismatch := range []string{"missing-csrf", "wrong-csrf", "foreign-organization", "expired-policy", "wrong-epoch"} {
		t.Run(mismatch, func(t *testing.T) {
			b := browser
			switch mismatch {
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
			case "expired-policy":
				b.Authority = providerUpdateOwner(t, time.Now().UTC().Add(-time.Minute))
			case "wrong-epoch":
				owner := providerUpdateOwner(t, time.Now().UTC().Add(time.Hour))
				owner.epoch = 2
				b.Authority = owner
			}
			out, err := selectService(b).ProviderUpdate(f.ctx, request)
			if err == nil || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
				t.Fatal("invalid original browser custody acquired update authority", err)
			}
		})
	}
	legacy, err := base.ForOrganization(browser.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	explicit := sso.ProviderUpdateRequest{CommandID: commandID(t), ProviderID: request.ProviderID, ExpectedVersion: request.ExpectedVersion, Configuration: request.Configuration, Mapping: request.Mapping, IdempotencyKey: request.Key}
	if out, err := legacy.ProviderUpdate(f.ctx, explicit); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
		t.Fatal("explicit bearer entry accepted cookie custody", err)
	}
	missingKey := request
	missingKey.Key = identity.IdempotencyKey{}
	if out, err := selectService(browser).ProviderUpdate(f.ctx, missingKey); !errors.Is(err, sso.ErrInvalidInput) || out.Completion.Binding.CommandID != "" {
		t.Fatal("browser update accepted a missing required key", err)
	}
	var keys int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&keys); err != nil || keys != 1 {
		t.Fatal("rejected browser admission retained retry state", keys, err)
	}
}

func TestNativeProviderUpdateBrowserFencesChangedPrimaryCustody(t *testing.T) {
	for _, boundary := range []string{"csrf", "session", "actor-authorization", "organization"} {
		t.Run(boundary, func(t *testing.T) {
			f, _, config, browser, request := newProviderUpdateBrowserFixture(t, "oidc")
			originalOwner := browser.Authority
			wrong, err := session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			browser.Authority = providerUpdateBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				evidence, err := originalOwner.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
				if err != nil {
					return evidence, err
				}
				once.Do(func() {
					switch boundary {
					case "csrf":
						err = providerUpdateBrowserCSRF(ctx, f, browser.CSRFKeys[0], wrong)
					case "session":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id='org-test-basic' AND session_id='session-owner'`)
					case "actor-authorization":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id='org-test-basic' AND policy_namespace='users' AND subject_id='owner'`)
					case "organization":
						_, err = f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id='org-test-basic' AND user_id='owner'`)
					}
				})
				return evidence, err
			})
			service, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.ProviderUpdate(f.ctx, request)
			if err == nil || out.Completion.Outcome == identity.CommitOutcomeCommitted || out.Provider.ID != "" {
				t.Fatal("changed primary authority passed the native Work fence", boundary, err)
			}
			var version string
			var effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT metadata_version::text,(SELECT count(*) FROM sso_providers.command_effects) FROM sso_providers.providers WHERE provider_id=$1`, request.ProviderID).Scan(&version, &effects); err != nil || version != "1" || effects != 1 {
				t.Fatal("authority withdrawal changed provider metadata", version, effects, err)
			}
		})
	}
}

func TestNativeProviderUpdateBrowserRecoveryReobservesOriginalAuthority(t *testing.T) {
	f, _, config, browser, request := newProviderUpdateBrowserFixture(t, "oidc")
	service, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.ProviderUpdate(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit browser original before authority withdrawal", err)
	}
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := providerUpdateBrowserCSRF(f.ctx, f, browser.CSRFKeys[0], wrong); err != nil {
		t.Fatal(err)
	}
	if out, err := service.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
		t.Fatal("stale original browser recovered retained command authority", err)
	}
	browser.CSRF = wrong
	fresh, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := fresh.ProviderUpdate(f.ctx, request); err != nil || !reflect.DeepEqual(out, created) {
		t.Fatal("fresh original session custody lost original keyed response", err)
	}
	originalOwner := browser.Authority
	withdrawnCSRF, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	browser.Authority = providerUpdateBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		evidence, err := originalOwner.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
		if err != nil {
			return evidence, err
		}
		once.Do(func() { err = providerUpdateBrowserCSRF(ctx, f, browser.CSRFKeys[0], withdrawnCSRF) })
		return evidence, err
	})
	withdrawing, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := withdrawing.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
		t.Fatal("authority withdrawn during recovery disclosed original custody", err)
	}
}

func TestNativeProviderUpdateBrowserSelectsSAMLExplicitly(t *testing.T) {
	f, _, config, browser, request := newProviderUpdateBrowserFixture(t, "saml")
	ordinary, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, browser)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := ordinary.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("browser update without SAML selection updated a SAML provider", err)
	}
	if selected, err := ordinary.WithSAMLRegistration("https://sso.example.com", nil); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
		t.Fatal("browser SAML update selected without a validator", err)
	}
	otherOrigin, err := ordinary.WithSAMLRegistration("https://other-origin.example", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := otherOrigin.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("browser SAML update crossed its SP origin", err)
	}
	selected, err := ordinary.WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	foreignToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	mismatched := browser
	mismatched.CSRF = foreignToken
	foreign, err := ssopg.NewProviderUpdateBrowserService(f.pool, config, mismatched)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err = foreign.WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := foreign.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("SAML-selected browser update bypassed original CSRF custody", err)
	}
	updated, err := selected.ProviderUpdate(f.ctx, request)
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Provider.Protocol != "saml" || updated.Provider.Version != 2 || updated.Provider.MappingVersion != 4 || updated.Provider.Enabled {
		t.Fatal("selected browser SAML update did not commit", err)
	}
	if retry, err := selected.ProviderUpdate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, updated) {
		t.Fatal("browser SAML update retry lost its original result", err)
	}
}
