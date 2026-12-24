//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// TestNativeEnforcementRoutesTheMaximumDomainSetWithinTheAdminBudget times a
// 128-domain v1 activation's routing and per-route sign-in checks. A provider
// routes only the domain its enablement proof binds, so 128 domains need 128
// enabled providers. One provider and its domain come from the real owners;
// the other 127 claims, proofs and providers are seeded test fixtures,
// because the owners' command velocity admits far fewer commands an hour.
// Routing and the checks read them exactly as they read owner-written rows.
func TestNativeEnforcementRoutesTheMaximumDomainSetWithinTheAdminBudget(t *testing.T) {
	x := newProviderEnableFixture(t)
	f := x.f
	source := string(enableRouteFixture(t, x, false))
	tenant, org := x.proof.TenantID, x.proof.OrganizationID
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	domains := []string{x.proof.Domain}
	for i := range 127 {
		domain := fmt.Sprintf("d%03d.maximum-domains.example.com", i)
		claim := fmt.Sprintf("maximum-domain-%03d", i)
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.domain_claims(tenant_id,organization_id,claim_id,canonical_domain,state,version)
 VALUES($1,$2,$3,$4,'requested',1)`, string(tenant), string(org), claim, domain); err != nil {
			t.Fatal("seed a domain claim", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.domain_evidence(tenant_id,organization_id,claim_id,canonical_domain,claim_version,proof_version,method,observed_at,expires_at,revoked,command_id)
 SELECT tenant_id,organization_id,$3,$4,1,1,'dns-txt',observed_at,expires_at,false,$5 FROM organization.domain_evidence WHERE tenant_id=$1 AND organization_id=$2 AND claim_id=$6`,
			string(tenant), string(org), claim, domain, "seeded-"+claim, string(x.proof.ClaimID)); err != nil {
			t.Fatal("seed a domain proof", err)
		}
		proof, err := repository.ResolveDomainProof(f.ctx, tenant, domain)
		if err != nil {
			t.Fatal("resolve a seeded proof", err)
		}
		if err := ssopg.SeedEnabledOIDCProviderCloneForTest(f.ctx, f.pool, x.config.Envelope, x.config.KeyReference, tenant, org, source, fmt.Sprintf("maximum-provider-%03d", i), proof); err != nil {
			t.Fatal("seed an enabled provider for the domain", err)
		}
		domains = append(domains, domain)
	}
	router := newProviderRouter(t, x, 128)
	const budget = 5 * time.Second
	started := time.Now()
	routes, err := ssopg.ObserveEnforcementRoutesForTest(f.ctx, router, tenant, org, domains)
	routed := time.Since(started)
	if err != nil || routes.Len() != 128 {
		t.Fatal("128-domain activation routing failed", routes.Len(), err)
	}
	if err := ssopg.RunEnforcementSigninChecksForTest(f.ctx, f.pool, routes); err != nil {
		t.Fatal("a routed domain failed its sign-in check", err)
	}
	elapsed := time.Since(started)
	t.Logf("128 domains on 128 providers: routing %s, routing plus per-route sign-in checks %s (administration budget %s)", routed, elapsed, budget)
	// For comparison: routing each domain on its own decrypts every enabled
	// provider's enablement proof again for every domain.
	started = time.Now()
	for _, domain := range domains {
		request, err := sso.NewDomainRouteRequest(tenant, domain, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := router.Route(f.ctx, request); err != nil {
			t.Fatal("route a domain on its own", domain, err)
		}
	}
	t.Logf("routing the same 128 domains one Route call at a time took %s", time.Since(started))
	if elapsed > budget/2 {
		t.Fatal("128-domain routing and checks use more than half the administration budget", elapsed)
	}
}

// The many-domain pass must route each domain exactly as Route does,
// including a configured default (an exact read of that provider), a broken
// default, an ambiguous automatic choice and a provider window over its limit.
func TestNativeEnforcementDomainRoutingMatchesRoute(t *testing.T) {
	x := newProviderEnableFixture(t)
	f := x.f
	tenant, org := x.proof.TenantID, x.proof.OrganizationID
	primary := enableRouteFixture(t, x, false)
	second := enableRouteFixture(t, x, true)
	routers := map[string]*ssopg.ProviderRouter{
		"ambiguous automatic choice": newProviderRouter(t, x, 4),
		"default":                    newProviderRouter(t, x, 4, ssopg.ProviderRouteDefault{TenantID: tenant, OrganizationID: org, Domain: x.proof.Domain, ProviderID: second}),
		"default primary":            newProviderRouter(t, x, 4, ssopg.ProviderRouteDefault{TenantID: tenant, OrganizationID: org, Domain: x.proof.Domain, ProviderID: primary}),
		"broken default":             newProviderRouter(t, x, 4, ssopg.ProviderRouteDefault{TenantID: tenant, OrganizationID: org, Domain: x.proof.Domain, ProviderID: "unavailable"}),
		"window over its limit":      newProviderRouter(t, x, 1),
	}
	for name, router := range routers {
		t.Run(name, func(t *testing.T) {
			request, err := sso.NewDomainRouteRequest(tenant, x.proof.Domain, "")
			if err != nil {
				t.Fatal(err)
			}
			single, singleErr := router.Route(f.ctx, request)
			batch, batchErr := ssopg.RouteOIDCDomainsForTest(f.ctx, router, tenant, org, []string{x.proof.Domain})
			if !errors.Is(batchErr, singleErr) || (singleErr == nil) != (batchErr == nil) {
				t.Fatalf("many-domain routing returned %v, Route returned %v", batchErr, singleErr)
			}
			if singleErr != nil {
				return
			}
			want, _ := single.Bindings()
			got, err := batch[0].Bindings()
			if err != nil || len(batch) != 1 || got.ProviderID != want.ProviderID || got.ProviderVersion != want.ProviderVersion ||
				got.CredentialGeneration != want.CredentialGeneration || got.Proof != want.Proof || batch[0].Protocol() != single.Protocol() {
				t.Fatal("many-domain routing selected another route than Route", got.ProviderID, want.ProviderID)
			}
		})
	}
}
