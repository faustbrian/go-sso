//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
	"github.com/faustbrian/go-sso"
	domainverification "github.com/faustbrian/go-sso/domain-verification"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/miekg/dns"
)

type domainBrowserPolicy struct {
	owner ssopg.ProviderUpdateAuthorization
}

func (p domainBrowserPolicy) ObserveDomainChallengeAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	return p.owner.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func installDomainProviderProfile(t *testing.T, f *orgFixture) {
	t.Helper()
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
	history := append(migrationList{}, f.history...)
	for _, source := range []migrations.Source{ssopg.ProviderUpdateMigrationSource{Version: 355}, ssopg.DomainChallengeProviderMigrationSource{Version: 356}, ssopg.ProviderCredentialsMigrationSource{Version: 357}, ssopg.ProviderEnableMigrationSource{Version: 358}} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install/replay provider-bound native suffix", err)
		}
	}
	f.history = history
}

func TestDomainProviderBoundRegistrationVerificationAndEnablement(t *testing.T) {
	f, _, config, browser, issuerConfig, preparation := newDomainNativeInitialIssuance(t)
	installDomainProviderProfile(t, f)
	var exchanges atomic.Int32
	issuerServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { exchanges.Add(1); w.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(issuerServer.Close)
	registrationOwner := providerRegistrationBrowserPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
		evidence, err := browser.Authority.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
		return ssopg.ProviderRegistrationAuthorizationEvidence(evidence), err
	})
	registrar, err := ssopg.NewProviderRegistrationBrowserService(f.pool, config, ssopg.ProviderRegistrationBrowserConfig{TenantID: browser.TenantID, Network: browser.Network, OrganizationID: browser.OrganizationID, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authority: registrationOwner})
	if err != nil {
		t.Fatal(err)
	}
	registration := providerRequest(t, issuerServer.URL, "provider-domain-register")
	registration.Domains = []string{"native-provider.example.com"}
	registered, err := registrar.ProviderRegisterOidc(f.ctx, ssopg.ProviderRegistrationBrowserRequest{Issuer: registration.Issuer, StaticMetadata: registration.StaticMetadata, Domains: registration.Domains, Mapping: registration.Mapping, Key: registration.IdempotencyKey})
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.Enabled || len(registered.Provider.VerifiedDomains) != 0 {
		t.Fatal("real disabled provider registration required", err)
	}
	sibling := providerRequest(t, issuerServer.URL+"/sibling", "provider-domain-sibling-register")
	sibling.Domains = registration.Domains
	other, err := registrar.ProviderRegisterOidc(f.ctx, ssopg.ProviderRegistrationBrowserRequest{Issuer: sibling.Issuer, StaticMetadata: sibling.StaticMetadata, Domains: sibling.Domains, Mapping: sibling.Mapping, Key: sibling.IdempotencyKey})
	if err != nil || other.Provider.Enabled || other.Provider.ID == registered.Provider.ID {
		t.Fatal("real separate disabled provider required", err)
	}
	reserved, err := f.service.PrepareReserveDomain(f.ctx, organization.DomainClaimRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ClaimID: "native-provider", Domain: registration.Domains[0], OrganizationVersion: 2, CorrelationID: "provider-domain-claim"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, reserved); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reserve actual provider-domain claim", err)
	}
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	zone := &dnsZone{records: map[string]string{}, ttl: 60}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(zone.serve)}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	resolver, err := domainverification.NewDNSResolver(packet.LocalAddr().String(), time.Second, 4096, 16)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := domainverification.NewProfile(domainverification.ProfileConfig{Clock: clock.System{}, MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := domainverification.NewEngine(profile, resolver)
	if err != nil {
		t.Fatal(err)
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
	ratePolicy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "provider-domain-observe", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 20, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := organizationpg.NewOperationCustodyConfig("domain", map[string][]byte{"domain": []byte(strings.Repeat("d", 32))})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := organizationpg.NewOperationService(f.service, organizationpg.OperationServiceConfig{ConfigurationID: "provider-domain-v1", Coordinator: config.Coordinator, RequestKeys: config.RequestKeys, Custody: custody, NewOrganizationID: func(context.Context) (organization.ID, error) {
		return "", errors.New("proof cannot allocate organization")
	}})
	if err != nil {
		t.Fatal(err)
	}
	selectNative := func(provider string) *ssopg.DomainChallengeBrowserService {
		t.Helper()
		service, err := ssopg.NewDomainChallengeBrowserService(f.ctx, f.pool, config, ssopg.DomainChallengeBrowserConfig{TenantID: browser.TenantID, OrganizationID: browser.OrganizationID, ProviderID: provider, Network: browser.Network, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authorization: domainBrowserPolicy{owner: browser.Authority}, Organizations: operations, Issuer: issuerConfig, Preparation: preparation, Engine: engine, Observation: sso.DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: ratePolicy}, ObservationKey: [32]byte{0x76}, ChallengeTTL: time.Hour})
		if err != nil {
			t.Fatal("select actual provider-bound native service", err)
		}
		return service
	}
	service := selectNative(registered.Provider.ID)
	issued, err := service.ChallengeDomain(f.ctx, ssopg.DomainChallengeBrowserRequest{ProviderID: registered.Provider.ID, ProviderVersion: 1, ClaimID: "native-provider", Domain: registration.Domains[0], OwnershipVersion: 3, ClaimVersion: 1, Method: sso.DomainProofDNS})
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Publication.ProviderID != registered.Provider.ID || issued.Publication.ProviderVersion != 1 || issued.Publication.Generation != 1 {
		t.Fatal("actual pending provider did not bind native challenge", err)
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	request := ssopg.DomainVerificationBrowserRequest{ProviderID: registered.Provider.ID, ProviderVersion: 1, ClaimID: "native-provider", Domain: registration.Domains[0], OwnershipVersion: 3, ClaimVersion: 1, Generation: 1, Method: sso.DomainProofDNS, Key: key("provider-domain-original-verify")}
	zone.publish(issued.Publication.Owner, "golib-sso="+strings.Repeat("0", 64))
	wrong := request
	wrong.Key = key("provider-domain-wrong-publication")
	if result, err := service.VerifyDomain(f.ctx, wrong); err == nil || result.Proof != (organization.DomainProof{}) {
		t.Fatal("wrong publication returned provider ownership", err)
	}
	zone.publish(issued.Publication.Owner, issued.Publication.Value)
	queries := zone.queries.Load()
	wrong = request
	wrong.ProviderID = other.Provider.ID
	wrong.Key = key("provider-domain-wrong-provider")
	if result, err := selectNative(other.Provider.ID).VerifyDomain(f.ctx, wrong); err == nil || result.Proof != (organization.DomainProof{}) || zone.queries.Load() != queries {
		t.Fatal("foreign configured provider borrowed original challenge", err)
	}
	wrong = request
	wrong.ProviderVersion = 2
	wrong.Key = key("provider-domain-wrong-version")
	if result, err := service.VerifyDomain(f.ctx, wrong); err == nil || result.Proof != (organization.DomainProof{}) || zone.queries.Load() != queries {
		t.Fatal("wrong provider version reached external observation", err)
	}
	verified, err := service.VerifyDomain(f.ctx, request)
	if err != nil || verified.Receipt.Outcome != identity.CommitOutcomeCommitted || verified.Proof.ClaimID != "native-provider" || verified.Proof.Domain != registration.Domains[0] {
		t.Fatal("provider-bound keyed native verification did not commit", err)
	}
	assertProofEffects := func() {
		t.Helper()
		var proofs, uses, audits, events int
		err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.domain_evidence WHERE claim_id='native-provider'),
 (SELECT count(*) FROM public.capability_identity_one_use g JOIN sso.domain_challenge_generation_history h ON h.challenge_digest=g.proof_fingerprint WHERE h.provider_id=$1 AND h.provider_version=1 AND g.command_id=$2 AND g.state='finalized' AND g.uses=1),
 (SELECT count(*) FROM audit.records WHERE action='identity.organization.verify_domain' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='domain_claim.verified.v1')`, registered.Provider.ID, string(verified.Receipt.Binding.CommandID)).Scan(&proofs, &uses, &audits, &events)
		if err != nil || proofs != 1 || uses != 1 || audits != 1 || events != 1 {
			t.Fatalf("provider-bound proof/use/audit/event effects %d/%d/%d/%d: %v", proofs, uses, audits, events, err)
		}
	}
	assertProofEffects()
	queries = zone.queries.Load()
	zone.publish(issued.Publication.Owner, "removed")
	retry, err := selectNative(registered.Provider.ID).VerifyDomain(f.ctx, request)
	if err != nil || retry.Proof != verified.Proof || retry.Receipt.Binding != verified.Receipt.Binding || zone.queries.Load() != queries {
		t.Fatal("historical key repeated DNS or changed proof command", err)
	}
	credentials, err := ssopg.NewProviderCredentialsBrowserService(f.pool, config, ssopg.ProviderCredentialsBrowserConfig{TenantID: browser.TenantID, Network: browser.Network, OrganizationID: browser.OrganizationID, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authority: credentialPolicyOwner{policy: fixturePolicy{}, until: time.Now().UTC().Add(time.Hour)}, IngressKeyID: config.KeyReference, MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ingress := nativeCredentialRequest(t, f, config, registered.Provider.ID, 1, 1)
	rotated, err := credentials.ProviderCredentialsRotate(f.ctx, ssopg.ProviderCredentialsBrowserRequest{ProviderID: ingress.ProviderID, ExpectedVersion: ingress.ExpectedVersion, CredentialReference: ingress.CredentialReference, OverlapPolicy: ingress.OverlapPolicy, Key: key("provider-domain-credential-install")})
	if err != nil || rotated.Version != 2 {
		t.Fatal("install real native credential after proof", err)
	}
	enable, err := ssopg.NewProviderEnableBrowserService(f.pool, config, ssopg.ProviderEnableBrowserConfig{TenantID: browser.TenantID, Network: browser.Network, OrganizationID: browser.OrganizationID, Cookie: browser.Cookie, CSRF: browser.CSRF, CSRFKeys: browser.CSRFKeys, Authority: enablePolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := enable.ProviderEnable(f.ctx, ssopg.ProviderEnableBrowserRequest{ProviderID: registered.Provider.ID, ExpectedVersion: 2, Domain: verified.Proof.Domain, Key: key("provider-domain-normal-enable")})
	if err != nil || !enabled.Provider.Enabled || enabled.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual native proof did not permit normal enablement", err)
	}
	retry, err = selectNative(registered.Provider.ID).VerifyDomain(f.ctx, request)
	if err != nil || retry.Proof != verified.Proof || zone.queries.Load() != queries {
		t.Fatal("provider enablement broke historical original proof recovery", err)
	}
	if exchanges.Load() != 0 {
		t.Fatal("domain proof or local enablement exchanged with provider")
	}
	assertProofEffects()
}
