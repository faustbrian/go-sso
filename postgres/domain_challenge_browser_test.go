package postgres

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestDomainChallengeBrowserDNSOwnerLengthBoundary(t *testing.T) {
	base := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "."
	for _, test := range []struct {
		name  string
		label int
		owner int
		valid bool
	}{
		{"maximum", 50, 254, true},
		{"one-byte-over", 51, 255, false},
		{"previously-committable-unverifiable", 52, 256, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			domain := base + strings.Repeat("d", test.label)
			if owner := len("_golib-sso." + domain + "."); owner != test.owner {
				t.Fatalf("fixture owner length %d, want %d", owner, test.owner)
			}
			if got := validDomainBrowserClaim("claim", domain, 1, 1); got != test.valid {
				t.Fatalf("native DNS admission for owner length %d = %t, want %t", test.owner, got, test.valid)
			}
		})
	}
}

func TestDomainChallengeBrowserOverlongDNSOwnerStopsBeforeNativeOwners(t *testing.T) {
	domain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 51)
	// Every downstream owner is deliberately absent. The public native methods
	// must reject the DNS owner before browser admission, storage or issuance.
	service := &DomainChallengeBrowserService{provider: &ProviderService{}, store: &domainChallengeGenerationStore{}, config: DomainChallengeBrowserConfig{ProviderID: "provider"}}
	request := DomainChallengeBrowserRequest{ProviderID: "provider", ProviderVersion: 1, ClaimID: "claim", Domain: domain, OwnershipVersion: 1, ClaimVersion: 1}
	issued, err := service.ChallengeDomain(t.Context(), request)
	if !errors.Is(err, sso.ErrInvalidInput) || issued.Publication.Value != "" || issued.Completion.Binding.CommandID != "" {
		t.Fatal("overlong DNS owner reached native issuance", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("overlong-dns-owner"))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := service.VerifyDomain(t.Context(), DomainVerificationBrowserRequest{ProviderID: request.ProviderID, ProviderVersion: request.ProviderVersion, ClaimID: request.ClaimID, Domain: domain, OwnershipVersion: request.OwnershipVersion, ClaimVersion: request.ClaimVersion, Generation: 1, Key: key})
	if !errors.Is(err, sso.ErrInvalidInput) || verified.Proof.Domain != "" || verified.Receipt.Binding.CommandID != "" {
		t.Fatal("overlong DNS owner reached native proof preparation", err)
	}
}

func TestDomainChallengeBrowserUnconfiguredCannotIssueOrVerify(t *testing.T) {
	for _, service := range []*DomainChallengeBrowserService{nil, {}} {
		issued, err := service.ChallengeDomain(t.Context(), DomainChallengeBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || issued.Publication.Value != "" {
			t.Fatal("unconfigured service revealed publication", err)
		}
		verified, err := service.VerifyDomain(t.Context(), DomainVerificationBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || verified.Proof.Domain != "" {
			t.Fatal("unconfigured service manufactured proof", err)
		}
	}
}
