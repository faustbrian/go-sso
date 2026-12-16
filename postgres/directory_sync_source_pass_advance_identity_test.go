package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// Preparation only: these tests select the private command identity and
// retained-binding guards. They do not fabricate source custody or Work.
func TestDirectorySourcePassAdvanceCommandIdentityRetainsOriginalVersion(t *testing.T) {
	scope := scim.Scope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection"}
	generation := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	original, err := directorySourcePassAdvanceCommandID(scope, generation, 7)
	if err != nil || original == generation || original == "" {
		t.Fatal("original advance command must be distinct from generation", err)
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		t.Fatal("advance command must be a native command identity", err)
	}
	retry, err := directorySourcePassAdvanceCommandID(scope, generation, 7)
	if err != nil || retry != original {
		t.Fatal("retry changed original command identity", err)
	}
	next, err := directorySourcePassAdvanceCommandID(scope, generation, 8)
	if err != nil || next == original {
		t.Fatal("a later caller version reused the original page command", err)
	}
	finish, err := directorySourcePassFinishCommandID(scope, generation)
	if err != nil || finish == original {
		t.Fatal("advance reused finish command identity", err)
	}
	for name, change := range map[string]func(*scim.Scope, *identity.CommandID){
		"tenant":       func(s *scim.Scope, _ *identity.CommandID) { s.TenantID = "other-tenant" },
		"organization": func(s *scim.Scope, _ *identity.CommandID) { s.OrganizationID = "other-organization" },
		"provider":     func(s *scim.Scope, _ *identity.CommandID) { s.ProviderID = "other-provider" },
		"connection":   func(s *scim.Scope, _ *identity.CommandID) { s.ConnectionID = "other-connection" },
		"generation":   func(_ *scim.Scope, id *identity.CommandID) { *id = "AgICAgICAgICAgICAgICAg" },
	} {
		t.Run(name, func(t *testing.T) {
			foreignScope, foreignGeneration := scope, generation
			change(&foreignScope, &foreignGeneration)
			got, err := directorySourcePassAdvanceCommandID(foreignScope, foreignGeneration, 7)
			if err != nil || got == original {
				t.Fatal("another immutable page scope reused the original command", err)
			}
		})
	}
}

func TestDirectorySourcePassAdvanceRecoveryKeepsCurrentActorSeparateFromOriginalPolicy(t *testing.T) {
	op := identity.SSODirectorySyncSourcePassAdvanceOperation()
	current := identity.CommandBinding{
		TenantID: "tenant", ActorID: "directory-actor", ActorKind: authorization.SubjectServiceAccount,
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RecordID: "AgICAgICAgICAgICAgICAg", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ",
		PolicyID: "current-policy", PolicyVersion: 9, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
	}
	original := current
	original.PolicyID, original.PolicyVersion = "original-policy", 2
	if !validDirectorySourcePassAdvanceRetainedBinding(current, original) {
		t.Fatal("fresh authorization metadata must not rewrite the original command binding")
	}
	for name, change := range map[string]func(*identity.CommandBinding){
		"actor":          func(b *identity.CommandBinding) { b.ActorID = "other-directory-actor" },
		"actor kind":     func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
		"user":           func(b *identity.CommandBinding) { b.UserID = "user" },
		"anonymous flow": func(b *identity.CommandBinding) { b.AnonymousFlowID = "flow" },
		"tenant":         func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		"generation":     func(b *identity.CommandBinding) { b.RecordID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"command":        func(b *identity.CommandBinding) { b.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"operation": func(b *identity.CommandBinding) {
			b.OperationID = identity.SSODirectorySyncSourcePassFinishOperation().OperationID
		},
		"schema": func(b *identity.CommandBinding) {
			b.SchemaID = identity.SSODirectorySyncSourcePassFinishOperation().SchemaID
		},
		"schema version":    func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"correlation":       func(b *identity.CommandBinding) { b.CorrelationID = "other-correlation" },
		"account link mode": func(b *identity.CommandBinding) { b.LinkMode = identity.AccountLinkExplicit },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := original
			change(&foreign)
			if validDirectorySourcePassAdvanceRetainedBinding(current, foreign) {
				t.Fatal("a foreign retained command became recoverable under current actor authority")
			}
		})
	}
}
