package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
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
