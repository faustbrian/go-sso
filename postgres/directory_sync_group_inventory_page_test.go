package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryGroupInventoryDriftPageRejectsMissingServiceAndCursor(t *testing.T) {
	for _, service := range []*DirectoryGroupSyncService{nil, {}} {
		page, err := service.ObserveInventoryDriftPage(context.Background(), DirectoryGroupInventoryDriftRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(page, DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("absent Group owner disclosed page", err)
		}
		budget := DirectoryGroupInventoryDriftPageBudget{GroupBudget: scim.SnapshotBudget{Resources: 1, Bytes: 1}, UserBudget: scim.SnapshotBudget{Resources: 1, Bytes: 1}, MaximumEdges: 1}
		page, err = service.ContinueInventoryDriftPage(context.Background(), DirectoryGroupInventoryDriftPageCursor{}, budget)
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(page, DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("absent Group owner disclosed successor", err)
		}
	}
}

func TestDirectoryGroupTargetedPreviewRequiresValidatedOwner(t *testing.T) {
	for _, service := range []*DirectoryGroupSyncService{nil, {}} {
		preview, err := service.WithTargetedGroupPreview()
		if !errors.Is(err, sso.ErrInvalidInput) || preview != nil {
			t.Fatal("targeted preview constructed without a validated Group owner", err)
		}
	}
}

func TestDirectoryGroupInventoryDriftPageProtectsImplicitSerialization(t *testing.T) {
	for _, test := range []struct {
		value any
		want  string
	}{
		{DirectoryGroupInventoryDriftPage{}, "sso.postgres.DirectoryGroupInventoryDriftPage(redacted)"},
		{DirectoryGroupInventoryDriftPageCursor{}, "sso.postgres.DirectoryGroupInventoryDriftPageCursor(redacted)"},
		{DirectoryGroupInventoryDriftPageBudget{}, "sso.postgres.DirectoryGroupInventoryDriftPageBudget(redacted)"},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(verb, test.value) != test.want {
				t.Fatal("Group paging disclosed original source custody", verb)
			}
		}
		if _, err := json.Marshal(test.value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("Group paging implicitly serialized", err)
		}
		if _, err := test.value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("Group paging implicitly text serialized", err)
		}
	}
}
