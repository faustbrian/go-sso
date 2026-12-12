//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type discoveredRegistrationResolverFunc func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error)

func (resolve discoveredRegistrationResolverFunc) ResolveOIDCRegistrationMetadata(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
	return resolve(ctx, issuer, source)
}

func discoveredBrowserRequest(t *testing.T, static ssopg.ProviderRegistrationBrowserRequest) ssopg.ProviderRegistrationDiscoveredBrowserRequest {
	t.Helper()
	return ssopg.ProviderRegistrationDiscoveredBrowserRequest{Issuer: static.Issuer, DiscoveryURL: url.URL{Scheme: "https", Host: "metadata.example.com", Path: "/approved.json", RawQuery: "revision=original"}, Domains: append([]string(nil), static.Domains...), Mapping: static.Mapping, Key: static.Key}
}

func newDiscoveredBrowserService(t *testing.T, f *orgFixture, config ssopg.ProviderServiceConfig, browser ssopg.ProviderRegistrationBrowserConfig, resolve ssopg.ProviderRegistrationMetadataResolver) *ssopg.ProviderRegistrationDiscoveredBrowserService {
	t.Helper()
	service, err := ssopg.NewProviderRegistrationDiscoveredBrowserService(f.pool, config, browser, resolve)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestNativeProviderRegistrationDiscoveredBrowserRetainsOriginalConfigurationAcrossRemoteChange(t *testing.T) {
	f, config, browser, static := newProviderRegistrationBrowserFixture(t)
	request := discoveredBrowserRequest(t, static)
	before := providerRegistrationBrowserEffectCounts(t, f)
	var calls atomic.Int32
	resolved := static.StaticMetadata
	resolve := discoveredRegistrationResolverFunc(func(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
		calls.Add(1)
		if issuer != request.Issuer || source.String() != request.DiscoveryURL.String() {
			t.Fatal("native preparation reselected configured issuer/source")
		}
		return resolved, ctx.Err()
	})
	out, err := newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(f.ctx, request)
	if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Provider.ID == "" || out.Provider.Enabled || out.Provider.Version != 1 || out.Provider.MappingVersion != 1 || len(out.Provider.VerifiedDomains) != 0 || out.VerificationRequirementCount != 2 || calls.Load() != 1 {
		t.Fatal("discovered original did not commit disabled OIDC v1 once", err)
	}
	after := providerRegistrationBrowserEffectCounts(t, f)
	assertProviderRegistrationBrowserEffectOnce(t, before, after)
	var originalEnvelope []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, out.Provider.ID).Scan(&originalEnvelope); err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.ParseEnvelope(originalEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(browser.TenantID), "organization": browser.OrganizationID, "provider": out.Provider.ID, "protocol": "oidc", "purpose": "static-configuration", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Metadata sso.OIDCStaticMetadataSpec
		Mapping  sso.AttributeMappingSpec
		Domains  []string
	}
	if err := json.Unmarshal(plain, &stored); err != nil {
		t.Fatal(err)
	}
	want, _ := static.StaticMetadata.Spec()
	if stored.Metadata != want || !reflect.DeepEqual(stored.Domains, request.Domains) {
		t.Fatal("native stored metadata differs from first approved resolver result")
	}
	changed := want
	changed.AuthorizationEndpoint += "?changed=remote"
	resolved, err = sso.NewOIDCStaticMetadata(changed)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, out) || calls.Load() != 1 || providerRegistrationBrowserEffectCounts(t, f) != after {
		t.Fatal("exact retry refetched remote metadata or repeated original effects", err)
	}
	var retainedEnvelope []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE provider_id=$1`, out.Provider.ID).Scan(&retainedEnvelope); err != nil || !reflect.DeepEqual(retainedEnvelope, originalEnvelope) {
		t.Fatal("retry rewrote original encrypted configuration", err)
	}
	for _, boundary := range []string{"issuer", "source", "domains", "mapping", "static-profile"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := request
			switch boundary {
			case "issuer":
				candidate.Issuer += "/changed"
			case "source":
				candidate.DiscoveryURL.RawQuery = "revision=changed"
			case "domains":
				candidate.Domains = []string{"other.example.com"}
			case "mapping":
				candidate.Mapping, err = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 2, SubjectClaim: "sub"})
			}
			var rejected sso.ProviderRegisterOidcResult
			if boundary == "static-profile" {
				rejected, err = providerRegistrationBrowserService(t, f, config, browser).ProviderRegisterOidc(f.ctx, static)
			} else {
				rejected, err = newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(f.ctx, candidate)
			}
			if !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(rejected, sso.ProviderRegisterOidcResult{}) || calls.Load() != 1 {
				t.Fatal("changed initiating selection passed original-key custody or fetched metadata", err)
			}
		})
	}
}

func TestNativeProviderRegistrationDiscoveredBrowserDeniesBeforeResolverAndRechecksReplay(t *testing.T) {
	f, config, browser, static := newProviderRegistrationBrowserFixture(t)
	request := discoveredBrowserRequest(t, static)
	var calls atomic.Int32
	resolve := discoveredRegistrationResolverFunc(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
		calls.Add(1)
		return static.StaticMetadata, nil
	})
	before := providerRegistrationBrowserEffectCounts(t, f)
	for _, boundary := range []string{"csrf", "authority"} {
		candidate := browser
		if boundary == "csrf" {
			candidate.CSRF = session.CSRFToken{}
		} else {
			candidate.Authority = providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
				e, err := providerRegistrationBrowserOwner(ctx, dc, epoch)
				e.Decision.Outcome = authorization.Deny
				return e, err
			})
		}
		if out, err := newDiscoveredBrowserService(t, f, config, candidate, resolve).ProviderRegisterOidc(f.ctx, request); err == nil || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) || calls.Load() != 0 {
			t.Fatal("unconfirmed current original custody reached discovery", boundary, err)
		}
	}
	if providerRegistrationBrowserEffectCounts(t, f) != before {
		t.Fatal("denied discovery retained native effects")
	}
	service := newDiscoveredBrowserService(t, f, config, browser, resolve)
	out, err := service.ProviderRegisterOidc(f.ctx, request)
	if err != nil || out.Provider.ID == "" || calls.Load() != 1 {
		t.Fatal(err)
	}
	after := providerRegistrationBrowserEffectCounts(t, f)
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := providerUpdateBrowserCSRF(f.ctx, f, browser.CSRFKeys[0], token); err != nil {
		t.Fatal(err)
	}
	if replay, err := service.ProviderRegisterOidc(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(replay, sso.ProviderRegisterOidcResult{}) || calls.Load() != 1 || providerRegistrationBrowserEffectCounts(t, f) != after {
		t.Fatal("withdrawn original CSRF disclosed or re-prepared discovered registration", err)
	}
	browser.CSRF = token
	if replay, err := newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(f.ctx, request); err != nil || !reflect.DeepEqual(replay, out) || calls.Load() != 1 {
		t.Fatal("current original session failed to recover without discovery", err)
	}
}

func TestNativeProviderRegistrationDiscoveredBrowserResolverFailureRetainsNoEffects(t *testing.T) {
	for _, boundary := range []string{"failure", "wrong-issuer", "zero", "canceled"} {
		t.Run(boundary, func(t *testing.T) {
			f, config, browser, static := newProviderRegistrationBrowserFixture(t)
			request := discoveredBrowserRequest(t, static)
			before := providerRegistrationBrowserEffectCounts(t, f)
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			resolve := discoveredRegistrationResolverFunc(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
				switch boundary {
				case "failure":
					return sso.OIDCStaticMetadata{}, errors.New("synthetic failure containing " + request.DiscoveryURL.String())
				case "wrong-issuer":
					spec, _ := static.StaticMetadata.Spec()
					spec.Issuer += "/other"
					return sso.NewOIDCStaticMetadata(spec)
				case "canceled":
					cancel()
					return static.StaticMetadata, nil
				}
				return sso.OIDCStaticMetadata{}, nil
			})
			out, err := newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(ctx, request)
			if err == nil || strings.Contains(err.Error(), "example.com") || !reflect.DeepEqual(out, sso.ProviderRegisterOidcResult{}) || providerRegistrationBrowserEffectCounts(t, f) != before {
				t.Fatal("resolver failure retained effects, metadata or input-bearing diagnostics", err)
			}
		})
	}
}

func TestNativeProviderRegistrationDiscoveredBrowserUnknownAndPendingNeverRefetch(t *testing.T) {
	for _, boundary := range []string{"committed", "pending"} {
		t.Run(boundary, func(t *testing.T) {
			f, config, browser, static := newProviderRegistrationBrowserFixture(t)
			request := discoveredBrowserRequest(t, static)
			var calls atomic.Int32
			resolve := discoveredRegistrationResolverFunc(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
				if calls.Add(1) != 1 {
					return sso.OIDCStaticMetadata{}, errors.New("original metadata must not be fetched again")
				}
				return static.StaticMetadata, nil
			})
			pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.providers")
			fault.beforeCommit.Store(boundary == "pending")
			service, err := ssopg.NewProviderRegistrationDiscoveredBrowserService(pool, config, browser, resolve)
			if err != nil {
				t.Fatal(err)
			}
			out, err := service.ProviderRegisterOidc(f.ctx, request)
			var unknown identity.UnknownCommitError
			if !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || out.Completion.Outcome != identity.CommitOutcomeUnknown || calls.Load() != 1 {
				t.Fatal("fixture did not retain actual original uncertain registration", err)
			}
			after := providerRegistrationBrowserEffectCounts(t, f)
			replay, err := newDiscoveredBrowserService(t, f, config, browser, resolve).ProviderRegisterOidc(f.ctx, request)
			if err != nil || replay.Completion.Binding != out.Completion.Binding || calls.Load() != 1 || providerRegistrationBrowserEffectCounts(t, f) != after {
				t.Fatal("uncertain original recovery fetched or changed native effects", err)
			}
			if boundary == "committed" && (replay.Completion.Outcome != identity.CommitOutcomeCommitted || replay.Provider.ID == "") {
				t.Fatal("original committed discovery was not reconciled")
			}
			if boundary == "pending" && (replay.Completion.Outcome != identity.CommitOutcomeInProgress || replay.Completion.RetryAfter <= 0 || replay.Provider.ID != "") {
				t.Fatal("pending discovery was reexecuted or lost bounded original observation")
			}
		})
	}
}
