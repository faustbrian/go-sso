package postgres

import (
	"bytes"
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

type providerDeletionSCIMDirectoryTeamRetirer interface {
	RetireProviderSCIMDirectoryTeamGrant(context.Context, sso.ProviderID, organization.CascadeID, uint64, ProviderDeletionSCIMDirectoryTeamTarget, identity.CommandID) (identity.CommandResult, error)
}

var _ providerDeletionSCIMDirectoryTeamRetirer = (*ProviderService)(nil)

func TestProviderDeletionSCIMDirectoryTeamBindsExactGrantAndVersion(t *testing.T) {
	scope := organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope{
		Scope: organizationpg.DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider",
			ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"},
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3, ExpectedVersion: 4,
	}
	selector := func(s organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) []byte {
		return (providerDeletionSCIMDirectoryTeamWork{scope: s}).appendSelector([]byte("same-provider-cascade"))
	}
	for _, change := range []func(*organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope){
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) {
			s.Scope.TenantID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) {
			s.Scope.OrganizationID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) {
			s.Scope.ProviderID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) {
			s.Scope.ConnectionID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) {
			s.Scope.GroupID = "Group"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.TeamID = "other" },
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.UserID = "other" },
		func(s *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.ExpectedVersion++ },
	} {
		other := scope
		change(&other)
		if bytes.Equal(selector(scope), selector(other)) {
			t.Fatal("another exact source or grant version resolved the same original command")
		}
	}
	if !bytes.Equal(selector(scope), selector(scope)) {
		t.Fatal("original retry changed its native request identity")
	}
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	phase := providerDeletionSessionAckPhase{scimDirectoryTeam: &providerDeletionSCIMDirectoryTeamWork{scope: scope, fields: fields}}
	if phase.Descriptor() != organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor() ||
		phase.operation() != organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementOperation() || phase.transition() != scope.Transition() {
		t.Fatal("native SSO command did not select the organization-owned retirement contract")
	}
}
