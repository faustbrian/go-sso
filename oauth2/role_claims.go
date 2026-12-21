package oauth2

import (
	"slices"

	"github.com/faustbrian/go-sso"
)

func (s *Service) selectRoleClaims(names []string, snapshotClaim string) error {
	// Match the existing organization role-mapping budget without expanding
	// the shared wire owner's 128-name projection limit.
	if len(names) > 100 {
		return sso.ErrInvalidInput
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] || name == s.mapping.SubjectClaim || name == snapshotClaim || slices.Contains(s.claims, name) {
			return sso.ErrInvalidInput
		}
		seen[name] = true
	}
	s.config.RoleClaimNames = slices.Clone(names)
	s.claims = append(s.claims, names...)
	if len(names) != 0 {
		// Reuse the wire owner's exact name/secret/resource validation. This
		// constructor-only placeholder opens no custody and performs no I/O.
		validator, err := s.provider([]byte("configuration-validation"))
		if err != nil {
			return sso.ErrInvalidInput
		}
		validator.Close()
	}
	return nil
}

// Snapshot validation precedes this projection. The configured names describe
// candidate role observations from that same endpoint response. Only complete
// booleans get source-assessment flags; the native owner decides their policy.
// No role IDs or permission to replace local grants are projected here.
func (s *Service) projectRoleClaims(assertion sso.ProtocolAssertion) (sso.ProtocolAssertion, error) {
	if len(s.config.RoleClaimNames) == 0 {
		return assertion, nil
	}
	attributes := slices.Clone(assertion.Attributes)
	for _, name := range s.config.RoleClaimNames {
		found := false
		for i, attribute := range attributes {
			spec, err := attribute.Spec()
			if err != nil {
				return sso.ProtocolAssertion{}, sso.ErrInvalidInput
			}
			if spec.Name != name {
				continue
			}
			// Preserve explicit absent/null/string observations for the native
			// role policy to settle in its original handoff. Rejecting them here
			// would hide a known refusal behind an unsettled exchange outcome.
			boolean := spec.Presence == sso.AttributeValue && spec.BooleanValue != nil
			spec.Verified, spec.Authoritative = boolean, boolean
			attributes[i], err = sso.NewVerifiedAttribute(spec)
			if err != nil {
				return sso.ProtocolAssertion{}, sso.ErrInvalidInput
			}
			found = true
			break
		}
		if !found {
			return sso.ProtocolAssertion{}, sso.ErrInvalidInput
		}
	}
	assertion.Attributes = attributes
	return sso.NewProtocolAssertion(assertion)
}
