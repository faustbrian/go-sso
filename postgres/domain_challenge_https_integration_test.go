//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// domainHTTPSEngineStub stands in for the HTTPS well-known fetcher, which
// go-sso/domain-verification proves separately. It records each observed
// request and reports a match only when told the document is published.
type domainHTTPSEngineStub struct {
	mu        sync.Mutex
	published bool
	observed  []sso.DomainProofRequest
}

func (e *domainHTTPSEngineStub) Observe(_ context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.observed = append(e.observed, r)
	class := sso.DomainObservedNoData
	if e.published {
		class = sso.DomainObservedMatch
	}
	now := time.Now().UTC()
	return sso.NewDomainProofObservation(r, class, now, now.Add(time.Minute), sso.DomainSourceHTTPS)
}

func (e *domainHTTPSEngineStub) calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.observed)
}

// The HTTPS well-known method issues a challenge bound to its method, publishes
// the exact URL and body, and verifies only through the configured HTTPS
// engine. A DNS verification of an HTTPS challenge conflicts before observing.
func TestDomainProviderBoundHTTPSChallengeAndVerification(t *testing.T) {
	f, _, config, browser, issuerConfig, preparation := newDomainNativeInitialIssuance(t)
	installDomainProviderProfile(t, f)
	issuerServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(issuerServer.Close)
	registrationOwner := providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
		evidence, err := browser.Authority.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
		return ssopg.ProviderRegistrationAuthorizationEvidence(evidence), err
	})
	registrar, err := ssopg.NewProviderRegistrationBrowserService(f.pool, config, ssopg.ProviderRegistrationBrowserConfig{TenantID: browser.TenantID, Network: browser.Network, OrganizationID: browser.OrganizationID, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authority: registrationOwner})
	if err != nil {
		t.Fatal(err)
	}
	registration := providerRequest(t, issuerServer.URL, "provider-domain-https-register")
	registration.Domains = []string{"native-https.example.com"}
	registered, err := registrar.ProviderRegisterOidc(f.ctx, ssopg.ProviderRegistrationBrowserRequest{Issuer: registration.Issuer, StaticMetadata: registration.StaticMetadata, Domains: registration.Domains, Mapping: registration.Mapping, Key: registration.IdempotencyKey})
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real disabled provider registration required", err)
	}
	reserved, err := f.service.PrepareReserveDomain(f.ctx, organization.DomainClaimRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ClaimID: "native-https", Domain: registration.Domains[0], OrganizationVersion: 2, CorrelationID: "provider-domain-https-claim"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, reserved); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reserve actual provider-domain claim", err)
	}
	limiter, err := memory.New(memory.Options{MaxKeys: 32, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	rate, err := ratelimit.NewService(limiter)
	if err != nil {
		t.Fatal(err)
	}
	ratePolicy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "provider-domain-https-observe", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 20, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := organizationpg.NewOperationCustodyConfig("domain", map[string][]byte{"domain": []byte(strings.Repeat("d", 32))})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := organizationpg.NewOperationService(f.service, organizationpg.OperationServiceConfig{ConfigurationID: "provider-domain-https-v1", Coordinator: config.Coordinator, RequestKeys: config.RequestKeys, Custody: custody, NewOrganizationID: func(context.Context) (organization.ID, error) {
		return "", errors.New("proof cannot allocate organization")
	}})
	if err != nil {
		t.Fatal(err)
	}
	dnsEngine, httpsEngine := &domainHTTPSEngineStub{}, &domainHTTPSEngineStub{}
	selectNative := func(https sso.DomainProofEngine) *ssopg.DomainChallengeBrowserService {
		t.Helper()
		service, err := ssopg.NewDomainChallengeBrowserService(f.ctx, f.pool, config, ssopg.DomainChallengeBrowserConfig{TenantID: browser.TenantID, OrganizationID: browser.OrganizationID, ProviderID: registered.Provider.ID, Network: browser.Network, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authorization: domainBrowserPolicy{owner: browser.Authority}, Organizations: operations, Issuer: issuerConfig, Preparation: preparation, Engine: dnsEngine, HTTPSEngine: https, Observation: sso.DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: ratePolicy}, ObservationKey: [32]byte{0x77}, ChallengeTTL: time.Hour})
		if err != nil {
			t.Fatal("select actual provider-bound native service", err)
		}
		return service
	}
	challenge := ssopg.DomainChallengeBrowserRequest{ProviderID: registered.Provider.ID, ProviderVersion: 1, ClaimID: "native-https", Domain: registration.Domains[0], OwnershipVersion: 3, ClaimVersion: 1, Method: sso.DomainProofHTTPS}
	if refused, err := selectNative(nil).ChallengeDomain(f.ctx, challenge); !errors.Is(err, sso.ErrInvalidInput) || refused.Publication.Value != "" {
		t.Fatal("HTTPS challenge issued without a configured HTTPS engine", err)
	}
	service := selectNative(httpsEngine)
	issued, err := service.ChallengeDomain(f.ctx, challenge)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Publication.Method != sso.DomainProofHTTPS ||
		issued.Publication.Owner != "https://native-https.example.com/.well-known/golib-sso" || !strings.HasPrefix(issued.Publication.Value, "golib-sso=") || len(issued.Publication.Value) != len("golib-sso=")+64 {
		t.Fatal("HTTPS challenge did not publish its exact well-known URL and body", err, issued.Publication.Owner)
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	request := ssopg.DomainVerificationBrowserRequest{ProviderID: registered.Provider.ID, ProviderVersion: 1, ClaimID: "native-https", Domain: registration.Domains[0], OwnershipVersion: 3, ClaimVersion: 1, Generation: 1, Method: sso.DomainProofHTTPS, Key: key("provider-domain-https-verify")}
	asDNS := request
	asDNS.Method, asDNS.Key = sso.DomainProofDNS, key("provider-domain-https-as-dns")
	if result, err := service.VerifyDomain(f.ctx, asDNS); err == nil || result.Proof != (organization.DomainProof{}) || dnsEngine.calls() != 0 || httpsEngine.calls() != 0 {
		t.Fatal("a DNS verification of an HTTPS challenge reached an observer or produced a proof", err)
	}
	unpublished := request
	unpublished.Key = key("provider-domain-https-unpublished")
	if result, err := service.VerifyDomain(f.ctx, unpublished); err == nil || result.Proof != (organization.DomainProof{}) || httpsEngine.calls() != 1 {
		t.Fatal("an unpublished well-known document produced a proof", err)
	}
	httpsEngine.mu.Lock()
	httpsEngine.published = true
	httpsEngine.mu.Unlock()
	verified, err := service.VerifyDomain(f.ctx, request)
	if err != nil || verified.Receipt.Outcome != identity.CommitOutcomeCommitted || verified.Proof.Method != organization.DomainHTTPS || verified.Proof.ClaimID != "native-https" || httpsEngine.calls() != 2 || dnsEngine.calls() != 0 {
		t.Fatal("HTTPS verification did not commit an HTTPS proof through the HTTPS engine only", err, verified.Proof.Method)
	}
	if observed := httpsEngine.observed[1]; observed.Method() != sso.DomainProofHTTPS || observed.Claim().Domain != registration.Domains[0] {
		t.Fatal("the HTTPS engine observed a request for another method or domain")
	}
	retry, err := service.VerifyDomain(f.ctx, request)
	if err != nil || retry.Proof != verified.Proof || retry.Receipt.Binding != verified.Receipt.Binding || httpsEngine.calls() != 2 {
		t.Fatal("historical key repeated the HTTPS observation or changed the proof", err)
	}
	sameKeyDNS := request
	sameKeyDNS.Method = sso.DomainProofDNS
	if result, err := service.VerifyDomain(f.ctx, sameKeyDNS); !errors.Is(err, sso.ErrConflict) || result.Proof != (organization.DomainProof{}) || httpsEngine.calls() != 2 || dnsEngine.calls() != 0 {
		t.Fatal("the committed HTTPS key replayed its proof for a DNS request instead of conflicting", err)
	}
}
