package postgres

import (
	"bytes"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestProviderDeletionSCIMRetirementSelectorSeparatesTargetAndVersion(t *testing.T) {
	original := providerDeletionSCIMRetirementWork{target: scimpg.SSOProviderDeletionConnectionRetirementScope{
		Scope: scim.ConnectionScope{ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAABA"}, ExpectedVersion: 1,
	}}
	selector := func(p providerDeletionSCIMRetirementWork) []byte {
		return p.appendSelector([]byte("same-provider-cascade"))
	}
	other := original
	other.target.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABQ"
	next := original
	next.target.ExpectedVersion++
	if bytes.Equal(selector(original), selector(other)) || bytes.Equal(selector(original), selector(next)) ||
		!bytes.Equal(selector(original), selector(original)) {
		t.Fatal("exact SCIM targets and versions must have distinct stable native request keys")
	}
}
