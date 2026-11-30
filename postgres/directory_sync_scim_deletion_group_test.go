package postgres

import (
	"errors"
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
)

func TestDirectorySyncSCIMDeletionGroupRequiresConfiguredService(t *testing.T) {
	var service *DirectorySyncService
	result, err := service.ReconcileSCIMDeletionGroup(t.Context(), scimorganization.DirectoryMapper{}, DirectorySyncSCIMDeletionGroupRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || result != (DirectorySyncSCIMDeletionGroupResult{}) {
		t.Fatal("unconfigured service exposed a reconciliation result", err)
	}
}
