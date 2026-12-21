package postgres

import (
	"github.com/faustbrian/go-sso"
)

// WithRoleSnapshot returns a selected copy for existing-linked-member repeat
// role synchronization. Each complete proof/mapping must equal the installed
// provider metadata; changed rules require a new mapping version. Missing/null/
// string role observations deny, never withdraw. Install the original provider
// role/source history and both native snapshot expansion/validation steps first.
// This does not select JIT, link an account, change static membership roles or
// confer authority. Same-profile JIT/role co-selection is rejected. Construction
// performs no I/O, secret borrowing, provider operation or current-state query.
func (s *ProviderOAuth2LoginCompletionService) WithRoleSnapshot(mappings []StaticOAuth2RoleSnapshotMapping) (*ProviderOAuth2LoginCompletionService, error) {
	if s == nil || s.start == nil || s.start.router == nil || s.start.directory == nil || s.effect == nil || len(mappings) == 0 || len(mappings) > len(s.profiles) {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.roleSnapshots = make(map[providerLoginProfileKey]providerOAuth2RoleSnapshotMapping, len(mappings))
	for _, mapping := range mappings {
		key := providerLoginProfileKey{organization: mapping.OrganizationID, provider: mapping.ProviderID}
		transport, completed := s.profiles[key]
		configured, started := s.start.oauthProfiles[key]
		_, duplicate := selected.roleSnapshots[key]
		_, jit := s.jitPolicies[key]
		if !completed || !started || duplicate || jit {
			return nil, sso.ErrInvalidInput
		}
		policy, err := newProviderOAuth2RoleSnapshotMapping(mapping, configured, transport, s.start.router.config.Clock)
		if err != nil {
			return nil, err
		}
		selected.roleSnapshots[key] = policy
	}
	return &selected, nil
}
