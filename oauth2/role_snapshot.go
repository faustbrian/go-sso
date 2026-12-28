package oauth2

import (
	"slices"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

// NewWithRoleSnapshot explicitly consumes a root-selected authenticated
// identity-endpoint role-snapshot policy through the existing shared OAuth2
// provider owner. Config, original admission, callback custody, attempt guard,
// resource limits and token handoff are unchanged. No I/O or secret access
// occurs here. The selected timestamp field must not collide with the stable
// subject or existing selected string/bool mapping fields. Zero selection fails.
// This adapter projects evidence only; it authenticates no provider guarantee
// and selects or persists no role, membership, account or session policy.
func NewWithRoleSnapshot(cfg Config) (*Service, error) {
	proof, err := cfg.IdentityProof.SpecWithRoleSnapshot()
	if err != nil || !proof.RoleSnapshot.Enabled() {
		return nil, sso.ErrInvalidInput
	}
	selection, err := proof.RoleSnapshot.Spec()
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	wire, err := oauth.NewOAuth2RoleSnapshotPolicy(oauth.OAuth2RoleSnapshotPolicySpec{
		EndpointContractID: selection.EndpointContractID, SnapshotClaim: selection.SnapshotClaim, MaximumAge: selection.MaximumAge,
	})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	service, err := newService(cfg, proof, nil)
	if err != nil {
		return nil, err
	}
	if selection.SnapshotClaim == service.mapping.SubjectClaim || slices.Contains(service.claims, selection.SnapshotClaim) {
		return nil, sso.ErrInvalidInput
	}
	service.roleSnapshot = wire
	if err := service.selectRoleClaims(cfg.RoleClaimNames, selection.SnapshotClaim); err != nil {
		return nil, err
	}
	if !service.wireProfileMatches() {
		return nil, sso.ErrInvalidInput
	}
	return service, nil
}

// The only production input is opaque evidence issued by the configured wire
// response owner. Public neutral specs are never accepted as callback input.
func (s *Service) withRoleSnapshot(exchange oauth.ExchangeResult, assertion sso.ProtocolAssertion, expires, now time.Time) (sso.ProtocolAssertion, error) {
	source := exchange.Identity.OAuth2RoleSnapshot()
	if !s.roleSnapshot.Enabled() {
		if source != (oauth.OAuth2RoleSnapshotEvidence{}) {
			return sso.ProtocolAssertion{}, sso.ErrInvalidInput
		}
		return assertion, nil
	}
	if source.ValidateAt(now) != nil {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	metadata, err := source.Spec()
	if err != nil {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	return s.projectRoleSnapshotSpec(metadata, assertion, expires, now)
}

func (s *Service) projectRoleSnapshotSpec(metadata oauth.OAuth2RoleSnapshotEvidenceSpec, assertion sso.ProtocolAssertion, expires, now time.Time) (sso.ProtocolAssertion, error) {
	base := s.config.Profile.Profile
	callback := s.config.Callback
	if callback == nil || !s.roleSnapshot.Enabled() {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	if metadata.Policy != s.roleSnapshot ||
		metadata.ProviderID != base.ID || metadata.ProviderProfileVersion != base.Version || metadata.Issuer != s.proof.Issuer ||
		metadata.IdentityEndpoint != s.config.Profile.Details.UserInfoEndpoint || metadata.ProviderSubject != assertion.ProviderSubject {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	if metadata.ObservedAt.Before(callback.ObservedAt) || metadata.ValidUntil.IsZero() || expires.After(metadata.ValidUntil) || expires.After(callback.ValidUntil) {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	transaction := s.config.Transaction
	evidence, err := sso.NewOAuthRoleSnapshotEvidence(sso.OAuthRoleSnapshotEvidenceSpec{
		Policy: s.config.IdentityProof,
		Provenance: sso.AttributeProvenance{
			ProviderID: sso.ProviderID(transaction.ProviderID), ProviderProfileVersion: transaction.ProviderVersion,
			Issuer: metadata.Issuer, Source: sso.AttributeSourceOAuthIdentityEndpoint,
		},
		OrganizationID: transaction.OrganizationID, ProviderSubject: metadata.ProviderSubject, MappingVersion: transaction.MappingVersion,
		SnapshotUnixSeconds: metadata.SnapshotUnixSeconds, ObservedAt: metadata.ObservedAt,
		ValidUntil: expires, ResourceValidUntil: metadata.ResourceValidUntil, CallbackValidUntil: callback.ValidUntil,
	})
	if err != nil {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	assertion.RoleSnapshot = evidence
	if assertion.ValidateOAuthRoleSnapshotAt(s.config.IdentityProof, now) != nil {
		return sso.ProtocolAssertion{}, sso.ErrInvalidInput
	}
	return s.projectRoleClaims(assertion)
}
