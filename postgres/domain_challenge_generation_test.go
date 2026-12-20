package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestDomainChallengeGenerationUnconfiguredStorageCannotPrepareOrRead(t *testing.T) {
	var zero domainChallengeGenerationStore
	if _, err := zero.prepare(context.Background(), identity.Command{}, [32]byte{1}, time.Time{}, time.Time{}, []byte{1}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured storage admitted a preparation")
	}
	if _, err := zero.readSelectedCustody(context.Background(), "tenant", "org", "claim"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured storage admitted a selected read")
	}
	if err := zero.stage(context.Background(), kernel.Work{}, nil, identity.Command{}, organization.DomainClaim{}, []byte{1}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured storage admitted a protected transition")
	}
}

func TestDomainChallengeGenerationSuccessorRequiresExactIndependentLineage(t *testing.T) {
	first := kernel.SSODomainChallengeIntent{OrganizationID: "org", ClaimID: "claim", Domain: "example.com",
		OwnershipVersion: 7, ClaimVersion: 1, Method: "dns", Generation: 1}
	if err := domainChallengeGenerationSuccessor(nil, first); err != nil {
		t.Fatal("first generation on an unselected claim", err)
	}
	next := first
	next.Generation = 2
	next.Method = "https"
	if err := domainChallengeGenerationSuccessor(&first, next); err != nil {
		t.Fatal("one selected successor may select another proof method", err)
	}
	for name, change := range map[string]func(*kernel.SSODomainChallengeIntent){
		"stale generation":     func(i *kernel.SSODomainChallengeIntent) { i.Generation = 1 },
		"skipped generation":   func(i *kernel.SSODomainChallengeIntent) { i.Generation = 3 },
		"another organization": func(i *kernel.SSODomainChallengeIntent) { i.OrganizationID = "other" },
		"replacement claim":    func(i *kernel.SSODomainChallengeIntent) { i.ClaimID = "replacement" },
		"ownership ABA":        func(i *kernel.SSODomainChallengeIntent) { i.OwnershipVersion++ },
		"claim version":        func(i *kernel.SSODomainChallengeIntent) { i.ClaimVersion++ },
		"domain drift":         func(i *kernel.SSODomainChallengeIntent) { i.Domain = "other.example" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := next
			change(&changed)
			if err := domainChallengeGenerationSuccessor(&first, changed); !errors.Is(err, sso.ErrConflict) {
				t.Fatal("changed original lineage admitted a successor")
			}
		})
	}
	if err := domainChallengeGenerationSuccessor(nil, next); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("an absent slot cannot begin at a successor generation")
	}
	exhausted := first
	exhausted.Generation = math.MaxUint64
	if err := domainChallengeGenerationSuccessor(&exhausted, first); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("exhausted generation wrapped to a fresh original")
	}
}
