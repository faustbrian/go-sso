package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// The scope must cite an event reference its profile accepts, so a malformed
// scope is refused before anything is erased.
func TestSSOOrganizationDeletionScopeChecksEventReference(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	valid := SSOOrganizationDeletionScope{TenantID: "tenant", OrganizationID: "organization", CascadeID: cascade, Generation: 1,
		EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: string(cascade)}
	if _, ok := ssoOrganizationDeletionSource(context.Background(), valid); !ok {
		t.Fatal("a valid scope was refused")
	}
	for name, mutate := range map[string]func(*SSOOrganizationDeletionScope){
		"event not an id":   func(s *SSOOrganizationDeletionScope) { s.EventID = "organization-deletion-event" },
		"unknown profile":   func(s *SSOOrganizationDeletionScope) { s.EventProfile = "other" },
		"zero generation":   func(s *SSOOrganizationDeletionScope) { s.Generation = 0 },
		"empty org":         func(s *SSOOrganizationDeletionScope) { s.OrganizationID = "" },
		"malformed cascade": func(s *SSOOrganizationDeletionScope) { s.CascadeID = "cascade" },
	} {
		scope := valid
		mutate(&scope)
		if _, ok := ssoOrganizationDeletionSource(context.Background(), scope); ok {
			t.Fatal(name, "was accepted")
		}
	}
}

// Every completed-login reader refuses the organization deletion marker
// definitely, before trying to open it as a sealed binding.
func TestSSOOrganizationDeletionLoginMarkerIsRefusedDefinitely(t *testing.T) {
	marker := ssoOrganizationDeletionLoginMarker(make([]byte, 16))
	if !ssoOrganizationDeletionRetiredLogin(marker) {
		t.Fatal("the marker was not recognized")
	}
	for _, other := range [][]byte{marker[:len(marker)-1], append(append([]byte{}, marker...), 0), []byte("sealed")} {
		if ssoOrganizationDeletionRetiredLogin(other) {
			t.Fatal("a non-marker was recognized", other)
		}
	}
	var config providerLoginPayloadConfig
	if _, err := config.openProviderLoginProtocolCallbackTerminal(context.Background(), providerLoginRowIdentity{}, marker, ""); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the marker was not refused definitely", err)
	}
}

// A nil storage error is no failure: storeError keeps it nil, even under a
// cancelled context, and still maps a real failure.
func TestStoreErrorKeepsNilAndMapsFailures(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{context.Background(), cancelled} {
		if err := storeError(ctx, nil); err != nil {
			t.Fatal("a nil storage error became a failure", err)
		}
	}
	if err := storeError(context.Background(), errors.New("driver")); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a driver failure was not unavailable", err)
	}
}

// The kept-for-revocation predicate admits exactly the installations the
// revocation authenticates with: every condition of the revocation's own
// current-epoch check appears in it, bound to the grant's columns, so a kept
// grant is never refused by RevokeGrant's epoch check.
func TestSSOOrganizationDeletionKeptMatchesRevocationEpoch(t *testing.T) {
	kept := strings.Join(strings.Fields(ssoOrganizationDeletionKeptSQL("v", "$3")), " ")
	bound := strings.NewReplacer("$4::numeric", "v.provider_version", "$5::numeric", "v.credential_generation",
		"$6::numeric", "v.mapping_version", "$7", "sha256(convert_to(v.issuer,'UTF8'))").Replace(providerGrantRevocationCurrentSQL)
	pieces := strings.Split(strings.Join(strings.Fields(bound), " "), " AND ")
	for i := 0; i < len(pieces); i++ {
		condition := strings.TrimSpace(pieces[i])
		// A BETWEEN's own AND joins its bounds back into one condition.
		if strings.Contains(condition, " BETWEEN ") && i+1 < len(pieces) {
			i++
			condition += " AND " + strings.TrimSpace(pieces[i])
		}
		if condition == "" {
			continue
		}
		if !strings.Contains(kept, condition) {
			t.Fatal("the kept predicate lacks the revocation epoch condition", condition)
		}
	}
}
