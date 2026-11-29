package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ObserveProviderSCIMDirectoryWork lists at most 64 exact active directory
// contributions for the provider deletion and selected consumer. Enable the
// native SCIM retirement profile and install the organization grant inventory
// migrations before use. The current operator must have provider-deletion
// authority. This observation never acknowledges cleanup, even when empty.
func (s *ProviderService) ObserveProviderSCIMDirectoryWork(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, limit uint16,
) (organizationpg.SSOProviderDirectoryInventoryPage, error) {
	var zero organizationpg.SSOProviderDirectoryInventoryPage
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, "")
	if err != nil || limit == 0 || limit > 64 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	scope, err := s.providerSCIMDirectoryObservationScope(ctx, provider, parsed, generation)
	if err != nil {
		return zero, err
	}
	page, err := s.config.Organizations.ObserveSSOProviderDirectoryInventory(ctx, scope, limit)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return page, nil
}

// PrepareProviderSCIMMembershipTarget obtains the native SCIM versions for
// one exact observed membership contribution. It does not decide that the
// current member belongs solely to this source. RemoveProviderSCIMMembership
// rechecks every version, the retained policy and the last-source condition
// inside its original protected command. This read does not grant authority
// to withdraw or change organization access.
func (s *ProviderService) PrepareProviderSCIMMembershipTarget(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, target organizationpg.SSOProviderDirectoryMembershipInventoryTarget,
) (ProviderDeletionSCIMMembershipTarget, error) {
	var zero ProviderDeletionSCIMMembershipTarget
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, target.Version, "")
	if err != nil || target.MemberVersion == 0 || target.MemberVersion == math.MaxUint64 || target.Version == 0 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	scope, err := s.providerSCIMDirectoryObservationScope(ctx, provider, parsed, generation)
	if err != nil {
		return zero, err
	}
	d := target.Source
	if d.TenantID != scope.TenantID || d.OrganizationID != scope.OrganizationID || d.ProviderID != scope.ProviderID {
		return zero, sso.ErrForbidden
	}
	connection := scim.ConnectionID(d.ConnectionID)
	native, err := s.deletionSCIM.ObserveSSOProviderDeletionManagedMembershipTarget(ctx, scimpg.SSOProviderDeletionManagedMembershipTargetScope{
		Scope: scim.ConnectionScope{TenantID: d.TenantID, OrganizationID: d.OrganizationID,
			ProviderID: scim.ProviderID(d.ProviderID), ProviderConnectionID: connection},
		CascadeID: scope.CascadeID, ResourceID: string(d.ResourceID), UserID: d.UserID,
	})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return ProviderDeletionSCIMMembershipTarget{ConnectionID: connection, ResourceID: string(d.ResourceID), UserID: d.UserID,
		ConnectionVersion: native.ConnectionVersion, ResourceVersion: native.ResourceVersion,
		MemberVersion: target.MemberVersion, ContributionVersion: target.Version}, nil
}

func (s *ProviderService) providerSCIMDirectoryObservationScope(ctx context.Context, provider sso.ProviderID,
	cascade identity.CascadeID, generation uint64,
) (organizationpg.SSOProviderDirectoryInventoryScope, error) {
	var zero organizationpg.SSOProviderDirectoryInventoryScope
	if s.deletionSCIM == nil {
		return zero, sso.ErrForbidden
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	phase := providerDeletionSessionAckPhase{service: s, raw: raw, scope: sessionpg.SSOProviderDeletionAcknowledgementScope{
		OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: cascade, Generation: generation,
	}}
	source, err := readProviderDeletionOrganizationSource(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMMembershipSourceSQL, phase.scimMembershipSourceArgs()...))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	return organizationpg.SSOProviderDirectoryInventoryScope{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
		ProviderID: organization.ID(provider), CascadeID: cascade, SourceGeneration: source.generation, MappingVersion: source.mappingVersion}, nil
}
