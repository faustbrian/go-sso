package postgres

import (
	"bytes"
	"reflect"
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestProviderDeletionSCIMMembershipRemovalBindsBothNativeOwners(t *testing.T) {
	scope := organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope{
		Source: organizationpg.DirectoryMembershipSource{
			TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", ProviderID: "oidc-provider",
			ConnectionID: "AAAAAAAAAAAAAAAAAAAABA", ResourceID: "retained-user", UserID: "member",
		},
		MemberVersion: 2, ExpectedVersion: 3, ConnectionVersion: 4, ResourceVersion: 5,
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 6, MappingVersion: 7,
	}
	target := scimMembershipPolicyScope(scope)
	if target.RecordID() == "" || target.RecordID() != scope.RecordID() || target.Transition() != scope.Transition() ||
		organizationpg.SSOProviderDeletionDirectoryMembershipRemovalOperation() != scimpg.SSOProviderDeletionManagedMembershipRemovalOperation() ||
		organizationpg.SSOProviderDeletionDirectoryMembershipRemovalDescriptor() != scimpg.SSOProviderDeletionManagedMembershipRemovalDescriptor() {
		t.Fatal("SCIM and organization must authorize the same original native command")
	}
	orgFields, orgErr := scope.Fields()
	scimFields, scimErr := target.Fields()
	if orgErr != nil || scimErr != nil || len(scimFields) > len(orgFields) || !reflect.DeepEqual(orgFields[:len(scimFields)], scimFields) {
		t.Fatal("SCIM fields do not match the original command's typed values", orgErr, scimErr)
	}
	selector := func(s organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) []byte {
		return (providerDeletionSCIMMembershipWork{scope: s}).appendSelector([]byte("same-provider-cascade"))
	}
	for _, vary := range []func(*organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope){
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) { s.Source.UserID = "other" },
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) { s.ExpectedVersion++ },
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) { s.ResourceVersion++ },
		func(s *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) { s.ConnectionVersion++ },
	} {
		other := scope
		vary(&other)
		if bytes.Equal(selector(scope), selector(other)) {
			t.Fatal("different targets or versions must not resolve the same native request")
		}
	}
	if !bytes.Equal(selector(scope), selector(scope)) {
		t.Fatal("exact retry changed its native request identity")
	}
}
