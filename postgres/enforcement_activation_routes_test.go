package postgres

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func testActivationRoute(domain string, provider sso.ProviderID, providerVersion, proofVersion, generation uint64) enforcementActivationRoute {
	return enforcementActivationRoute{provider: provider, selected: sso.DomainRouteBinding{ProviderID: provider, ProviderVersion: providerVersion,
		CredentialGeneration: generation, Proof: sso.DomainProofCheckpoint{
			Key: organization.DomainProofKey{TenantID: "tenant", OrganizationID: "owner", Domain: domain}, ProofVersion: proofVersion}}}
}

// One route keeps the exact named intent fields of single-domain activation,
// so a command journaled before multi-domain support still matches its retry.
func TestEnforcementRouteFieldsKeepTheSingleDomainIntent(t *testing.T) {
	got := enforcementRouteFields([]enforcementActivationRoute{testActivationRoute("a.example", "provider-a", 9, 4, 3)})
	want := []identity.FeatureField{
		{Name: "sso.enforcement.provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider-a"}},
		{Name: "sso.enforcement.domain", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "a.example"}},
		{Name: "sso.enforcement.provider-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 9}},
		{Name: "sso.enforcement.domain-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 4}},
		{Name: "sso.enforcement.credential-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
	}
	if len(got) != len(want) {
		t.Fatal("single-domain intent changed shape", got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Value.Kind != want[i].Value.Kind || got[i].Value.Text != want[i].Value.Text || got[i].Value.Uint64 != want[i].Value.Uint64 {
			t.Fatal("single-domain intent field changed", i, got[i].Name)
		}
	}
}

// Several routes bind their count and one digest that changes with any
// route's domain, provider or version, so another route set is another intent.
func TestEnforcementRouteFieldsBindEveryRoute(t *testing.T) {
	base := []enforcementActivationRoute{testActivationRoute("a.example", "provider-a", 9, 4, 3), testActivationRoute("b.example", "provider-b", 2, 6, 1)}
	digest := func(routes []enforcementActivationRoute) []byte {
		t.Helper()
		fields := enforcementRouteFields(routes)
		if len(fields) != 2 || fields[0].Name != "sso.enforcement.route-count" || fields[0].Value.Uint64 != uint64(len(routes)) ||
			fields[1].Name != "sso.enforcement.routes" || len(fields[1].Value.Bytes) != 32 {
			t.Fatal("multi-domain intent has the wrong shape", fields)
		}
		return fields[1].Value.Bytes
	}
	original := digest(base)
	if !bytes.Equal(digest(base), original) {
		t.Fatal("the same routes produced another digest")
	}
	for name, route := range map[string]enforcementActivationRoute{
		"domain":           testActivationRoute("c.example", "provider-b", 2, 6, 1),
		"provider":         testActivationRoute("b.example", "provider-a", 2, 6, 1),
		"provider version": testActivationRoute("b.example", "provider-b", 3, 6, 1),
		"proof version":    testActivationRoute("b.example", "provider-b", 2, 7, 1),
		"generation":       testActivationRoute("b.example", "provider-b", 2, 6, 2),
	} {
		if bytes.Equal(digest([]enforcementActivationRoute{base[0], route}), original) {
			t.Fatalf("changing a route's %s kept the original digest", name)
		}
	}
	// Length-prefixed parts: moving bytes between domain and provider differs.
	shifted := []enforcementActivationRoute{testActivationRoute("a.example", "provider-a", 9, 4, 3), testActivationRoute("b.exampleprovider", "-b", 2, 6, 1)}
	if bytes.Equal(digest(shifted), original) {
		t.Fatal("route digest is ambiguous across part boundaries")
	}
	var many []enforcementActivationRoute
	for i := range maximumEnforcementDomains {
		many = append(many, testActivationRoute(string(rune('a'+i%26))+string(rune('a'+i/26))+".example", "provider", 1, 1, 1))
	}
	// The feature intent holds at most 128 fields; a full route set stays two.
	if got := enforcementRouteFields(many); len(got) != 2 || got[0].Value.Uint64 != maximumEnforcementDomains {
		t.Fatal("a 128-domain route set does not bind as count and digest", len(got))
	}
}

// A later route must have observed exactly the organization authority the
// first route locked, whichever provider it routes to.
func TestSameEnforcementAuthorityRequiresTheLockedOrganizationVersions(t *testing.T) {
	first := testActivationRoute("a.example", "provider", 9, 4, 3)
	first.readiness.authority.organization = organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: "owner", Version: 5, CredentialVersion: 2}
	later := testActivationRoute("b.example", "other-provider", 1, 7, 1)
	later.readiness.authority.organization = first.readiness.authority.organization
	if !sameEnforcementAuthority(first, later) {
		t.Fatal("a later route under the same locked authority was refused")
	}
	for name, change := range map[string]func(*organization.CredentialAuthorityObservation){
		"tenant":             func(o *organization.CredentialAuthorityObservation) { o.TenantID = "other" },
		"organization":       func(o *organization.CredentialAuthorityObservation) { o.OrganizationID = "other" },
		"version":            func(o *organization.CredentialAuthorityObservation) { o.Version++ },
		"credential version": func(o *organization.CredentialAuthorityObservation) { o.CredentialVersion++ },
	} {
		changed := later
		change(&changed.readiness.authority.organization)
		if sameEnforcementAuthority(first, changed) {
			t.Fatalf("a later route with another %s reused the first route's lock", name)
		}
	}
}

// The native profile routes its domain in canonical form, as route requests
// compare it, so non-canonical input keeps working; it still needs a provider.
func TestNativeEnforcementTargetsCanonicalizeTheDomain(t *testing.T) {
	got, err := nativeEnforcementTargets("SSO.Example.COM", "provider")
	if err != nil || len(got) != 1 || got[0].domain != "sso.example.com" || got[0].provider != "provider" {
		t.Fatal("native target was not canonicalized", got, err)
	}
	for name, c := range map[string]struct {
		domain   string
		provider sso.ProviderID
	}{"no provider": {"sso.example.com", ""}, "invalid domain": {"not a domain", "provider"}, "email": {"user@example.com", "provider"}} {
		if _, err := nativeEnforcementTargets(c.domain, c.provider); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("%s: got %v, want invalid input", name, err)
		}
	}
}
