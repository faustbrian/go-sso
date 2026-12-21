package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryGroupGenerationContributorRejectsUnboundOwner(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*DirectoryGroupSyncService{nil, {}} {
		contributor, err := owner.ForGeneration(id)
		if !errors.Is(err, sso.ErrInvalidInput) || contributor != nil {
			t.Fatal("an unconfigured owner exposed a generation contributor", err)
		}
	}
}
