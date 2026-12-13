package postgres

import (
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// WithMemberSourceProvenance returns a separately selected Group executor that
// records the last authenticated direct member-edge write at its exact retained
// parent/member versions. Install Organization's DirectoryTeamMemberMigrationSource
// before selecting it. The original executor, legacy command bytes and original
// receipt recovery remain unchanged; settled commands are never relabeled.
// This borrows the same primary, source and policy owners, performs no IO and
// starts no workers. The evidence proves neither uniqueness nor effective access
// and cannot authorize broad removal or sibling-source absence.
func (s *DirectoryGroupSyncService) WithMemberSourceProvenance() (*DirectoryGroupSyncService, error) {
	if s == nil || s.pool == nil || s.directory == nil || s.organizations == nil || s.config.Source == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.memberSourceProvenance = true
	return &selected, nil
}

// WithMemberSourceProvenance selects the same optional member-edge evidence for
// this mixed executor's Group children, including an explicitly mapped role's
// existing native Work. User children and original replay/custody stay unchanged.
// Install Organization's DirectoryTeamMemberMigrationSource first. It clones the
// executor, borrows its existing owners and adds no workflow, SQL or authority.
func (s *DirectoryMixedSyncService) WithMemberSourceProvenance() (*DirectoryMixedSyncService, error) {
	if s == nil || s.core == nil {
		return nil, sso.ErrInvalidInput
	}
	core, err := s.core.WithMemberSourceProvenance()
	if err != nil {
		return nil, err
	}
	selected := *s
	selected.core = core
	return &selected, nil
}

func (p *directorySyncChild) memberSourceProvenanceSelected() bool {
	return p != nil && p.service != nil && p.service.memberSourceProvenance && p.user == nil
}

func (p *directorySyncChild) prepareDirectoryTeamGrant(input organizationpg.DirectoryTeamGrantInput) (organizationpg.DirectoryTeamGrantUpdate, error) {
	if !p.memberSourceProvenanceSelected() {
		return organizationpg.NewDirectoryTeamGrantUpdate(input)
	}
	source, err := p.directoryTeamMemberSource(input.Scope, input.Active)
	if err != nil {
		return organizationpg.DirectoryTeamGrantUpdate{}, err
	}
	return organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(input, source)
}

func (p *directorySyncChild) directoryTeamMemberSource(scope organizationpg.DirectoryTeamGrantScope, active bool) (organizationpg.DirectoryTeamMemberSource, error) {
	b, generation, bindings := p.batch, p.generation, p.admission.bindings
	expectedSource := scim.Scope{TenantID: b.TenantID, OrganizationID: b.OrganizationID, ProviderID: string(b.ProviderID), ConnectionID: b.ConnectionID}
	if bindings.Scope != expectedSource || bindings.ConnectionVersion == 0 || generation.ProviderVersion == 0 ||
		generation.Provider != b.ProviderID || generation.MappingVersion != b.MappingVersion || generation.Number != b.Generation ||
		scope.TenantID != b.TenantID || scope.OrganizationID != b.OrganizationID || scope.ProviderID != organization.ID(b.ProviderID) ||
		scope.ConnectionID != organization.ID(b.ConnectionID) || scope.GroupID != organization.ID(p.edge.GroupID) || scope.UserID != p.binding.UserID || active != p.edge.Present {
		return organizationpg.DirectoryTeamMemberSource{}, identity.ForbiddenError{}
	}
	if _, err := p.edge.Field(); err != nil {
		return organizationpg.DirectoryTeamMemberSource{}, err
	}
	// SCIM's original Apply/final edge fences authenticate this resource's
	// stored local User link. The mapper's local User is never a resource ID.
	return organizationpg.DirectoryTeamMemberSource{Scope: scope, MemberResourceID: organization.ID(p.edge.UserID),
		ProviderVersion: generation.ProviderVersion, MappingVersion: b.MappingVersion, ConnectionVersion: bindings.ConnectionVersion}, nil
}

func (p *directorySyncChild) requireMemberSourceProvenance() error {
	if !p.memberSourceProvenanceSelected() {
		return nil
	}
	scope := p.teamScope
	if p.role != nil {
		scope = p.role.source.Scope
	}
	source, err := p.directoryTeamMemberSource(scope, p.edge.Present)
	if err != nil {
		return err
	}
	if !p.update.MatchesMemberSource(source, p.edge.Present) {
		return identity.ForbiddenError{}
	}
	return nil
}
