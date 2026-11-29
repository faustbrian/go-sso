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

type providerDeletionSCIMMembershipGrantRetirer interface {
	RetireProviderSCIMMembershipGrant(context.Context, sso.ProviderID, organization.CascadeID, uint64, ProviderDeletionSCIMMembershipGrantTarget, identity.CommandID) (identity.CommandResult, error)
}

var _ providerDeletionSCIMMembershipGrantRetirer = (*ProviderService)(nil)

func TestProviderDeletionSCIMMembershipGrantBindsIncarnationAndSurvivor(t *testing.T) {
	scope := organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope{
		Source: organizationpg.DirectoryMembershipSource{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider",
			ConnectionID: "connection", ResourceID: "resource", UserID: "member"},
		MemberVersion: 1, ExpectedVersion: 2, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 3, MappingVersion: 4,
		Survivor: organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{
			Source: organizationpg.DirectoryMembershipSource{TenantID: "tenant", OrganizationID: "organization", ProviderID: "independent",
				ConnectionID: "surviving-connection", ResourceID: "surviving-resource", UserID: "member"},
			ExpectedVersion: 5, SourceGeneration: 6, MappingVersion: 7},
	}
	selector := func(s organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) []byte {
		return (providerDeletionSCIMMembershipGrantWork{scope: s}).appendSelector([]byte("same-provider-cascade"))
	}
	for _, change := range []func(*organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope){
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.TenantID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.OrganizationID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.ProviderID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.ConnectionID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.ResourceID = "Resource"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Source.UserID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.MemberVersion++ },
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.ExpectedVersion++
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.Source.ProviderID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.Source.ConnectionID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.Source.ResourceID = "other"
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.ExpectedVersion++
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.SourceGeneration++
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor.MappingVersion++
		},
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
		},
	} {
		other := scope
		change(&other)
		if bytes.Equal(selector(scope), selector(other)) {
			t.Fatal("another contribution, incarnation, expected version or survivor resolved the same original command")
		}
	}
	if !bytes.Equal(selector(scope), selector(scope)) {
		t.Fatal("exact original retry changed its native request identity")
	}
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	phase := providerDeletionSessionAckPhase{scimMembershipGrant: &providerDeletionSCIMMembershipGrantWork{scope: scope, fields: fields}}
	if phase.Descriptor() != organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor() ||
		phase.operation() != organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementOperation() || phase.transition() != scope.Transition() {
		t.Fatal("native SSO command did not select the organization-owned access-preserving retirement contract")
	}
}
