package postgres

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestProviderDeletionAuditRetainsExactOriginalBinding(t *testing.T) {
	const originalID identity.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	binding := identity.CommandBinding{
		CommandID: originalID, TenantID: "tenant-a", UserID: "original-admin", ActorID: "original-admin",
		ActorKind: authorization.SubjectUser, OperationID: providerDeleteOperation,
		SchemaID: "sso-provider-delete-v1", SchemaVersion: 1,
		RecordID: "provider-a", CorrelationID: string(originalID), PolicyID: "historic-policy", PolicyVersion: 7,
	}
	encode := func(b identity.CommandBinding) []byte {
		t.Helper()
		wire, err := json.Marshal(providerStoredBinding(b))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	canonical := encode(binding)
	got, err := decodeProviderDeletionAuditBinding(canonical, binding.TenantID, "provider-a", originalID)
	if err != nil || got != binding {
		t.Fatal("deletion audit must preserve the full historical command binding", err)
	}
	for _, reject := range []struct {
		name string
		edit func(*identity.CommandBinding)
	}{
		{"tenant", func(b *identity.CommandBinding) { b.TenantID = "tenant-b" }},
		{"provider", func(b *identity.CommandBinding) { b.RecordID = "provider-b" }},
		{"operation", func(b *identity.CommandBinding) { b.OperationID = "identity.sso.provider.update" }},
		{"actor-binding", func(b *identity.CommandBinding) { b.ActorID = "current-admin" }},
		{"correlation", func(b *identity.CommandBinding) { b.CorrelationID = "other" }},
		{"command", func(b *identity.CommandBinding) { b.CommandID = "AgICAgICAgICAgICAgICAg" }},
	} {
		t.Run(reject.name, func(t *testing.T) {
			changed := binding
			reject.edit(&changed)
			if got, err := decodeProviderDeletionAuditBinding(encode(changed), binding.TenantID, "provider-a", originalID); err == nil || got != (identity.CommandBinding{}) {
				t.Fatal("conflicting original binding was accepted")
			}
		})
	}
	for _, raw := range [][]byte{nil, append(canonical, '\n'), []byte(strings.Repeat(" ", 4097))} {
		if got, err := decodeProviderDeletionAuditBinding(raw, binding.TenantID, "provider-a", originalID); err == nil || got != (identity.CommandBinding{}) {
			t.Fatal("missing, noncanonical or oversized original binding was accepted")
		}
	}
}
