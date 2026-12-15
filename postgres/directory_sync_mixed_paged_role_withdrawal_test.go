package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso"
)

type pagedDiscoveredRoleWithdrawalAPI interface {
	ApplyPagedDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

func TestDirectoryMixedPagedRoleWithdrawalRequiresRetainedOwnerAndBoundedBudget(t *testing.T) {
	for _, worker := range []*DirectoryMixedSyncService{nil, {}, {core: &DirectoryGroupSyncService{}}} {
		consumer, ok := any(worker).(pagedDiscoveredRoleWithdrawalAPI)
		if !ok {
			t.Fatal("native mixed consumer cannot discover a bounded paged role withdrawal")
		}
		for _, budget := range [][2]uint16{{0, 1}, {1, 0}, {129, 1}, {1, 129}, {1, 1}, {128, 128}} {
			result, err := consumer.ApplyPagedDiscoveredRoleWithdrawal(context.Background(), "provider", budget[0], budget[1])
			if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
				t.Fatal("invalid owner or page budget admitted role discovery", budget, err)
			}
		}
	}
	worker := &DirectoryMixedSyncService{core: &DirectoryGroupSyncService{}, custody: &directoryMixedCustody{}}
	for _, budget := range [][2]uint16{{0, 1}, {1, 0}, {129, 1}, {1, 129}} {
		result, err := worker.ApplyPagedDiscoveredRoleWithdrawal(context.Background(), "provider", budget[0], budget[1])
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("invalid page budget admitted role discovery", budget, err)
		}
	}
}
