package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// ForGeneration adapts the existing native Group executor to the upstream
// DirectorySyncContributor port for one opaque generation. Construction performs
// no I/O, authorization or generation admission and starts no work. The caller
// retains the service, primary and configured source for the contributor's
// lifetime, and must not mutate a batch concurrently with ApplyDirectoryDelta.
//
// Every call delegates unchanged to Apply: it still requires the exact admitted
// generation, provider, mapping, source, service-account decision and original
// child Work before advancing the retained checkpoint. Retry an unknown outcome
// with the same batch, child IDs and predecessor; this adapter never allocates
// replacement commands, renews authority or owns another cursor or journal.
func (s *DirectoryGroupSyncService) ForGeneration(id identity.CommandID) (sso.DirectorySyncContributor, error) {
	if s == nil || s.pool == nil || s.pool.Raw() == nil {
		return nil, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return nil, sso.ErrInvalidInput
	}
	return directoryGroupGenerationContributor{service: s, generation: id}, nil
}

type directoryGroupGenerationContributor struct {
	service    *DirectoryGroupSyncService
	generation identity.CommandID
}

var _ sso.DirectorySyncContributor = directoryGroupGenerationContributor{}

func (c directoryGroupGenerationContributor) ApplyDirectoryDelta(ctx context.Context, batch sso.DirectoryDeltaBatch) (sso.DirectoryApplyResult, error) {
	return c.service.Apply(ctx, c.generation, batch)
}

func (directoryGroupGenerationContributor) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, "sso.postgres.DirectoryGroupGenerationContributor(redacted)")
}

func (directoryGroupGenerationContributor) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
