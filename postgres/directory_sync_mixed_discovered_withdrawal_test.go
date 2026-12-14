package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryMixedDiscoveredWithdrawalRequiresRetainedOwner(t *testing.T) {
	for _, worker := range []*DirectoryMixedSyncService{nil, {}} {
		result, err := worker.ApplyDiscoveredWithdrawal(context.Background(), "provider", scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("an absent or non-retained owner admitted discovered withdrawal", err)
		}
	}
}
