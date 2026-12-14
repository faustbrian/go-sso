package postgres

import "github.com/faustbrian/go-sso"

// WithProviderDeletionSessionSourceManifest returns a detached browser owner
// selecting the native frozen session-source profile. Install the existing
// ProviderDeletionSessionSourceManifestMigrationSource before admission and
// preserve this selection on exact replay. Legacy deletions cannot adopt a
// manifest later: the profile is part of the original prepared request intent.
// This performs no I/O, preserves cookie/CSRF and current deletion authority,
// and enables neither session settlement nor any consumer acknowledgement.
func (s *ProviderDeletionBrowserService) WithProviderDeletionSessionSourceManifest() (*ProviderDeletionBrowserService, error) {
	if s == nil || s.provider == nil {
		return nil, sso.ErrInvalidInput
	}
	provider, err := s.provider.WithProviderDeletionSessionSourceManifest()
	if err != nil {
		return nil, err
	}
	return &ProviderDeletionBrowserService{provider: provider}, nil
}
