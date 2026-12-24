package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// A provider is enabled with exactly one domain's proof and routes only that
// domain: the router never selects it for a second domain it is registered
// for. This is why enforcing N domains needs N enabled providers, and why two
// enforced domains never share a provider.
func TestProviderRouteRefusesASecondDomainForOneProvider(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	proofFor := func(domain, claim string) organization.DomainProof {
		return organization.DomainProof{TenantID: "tenant", OrganizationID: "organization", ClaimID: organization.ID(claim), Domain: domain,
			ProofVersion: 1, ObservedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	}
	enabledFor := proofFor("a.example.com", "claim-a")
	second := proofFor("b.example.com", "claim-b")
	r := &ProviderRouter{config: ProviderRouterConfig{Clock: clock.System{}, PolicyVersion: 1, Lifetime: 8 * time.Second}}
	candidates := []routeCandidate{{row: routeProviderRecord{id: "provider", enabled: true}, version: 3, generation: 1, proof: enabledFor}}
	request, err := sso.NewDomainRouteRequest("tenant", second.Domain, "")
	if err != nil {
		t.Fatal(err)
	}
	// Selection refuses before any credential read, so a nil pool is never used.
	if _, err := r.selectRoute(context.Background(), request, providerProtocolOIDC, second, "", now, now.Add(8*time.Second), candidates); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a provider enabled for one domain was selected for a second domain", err)
	}
}
