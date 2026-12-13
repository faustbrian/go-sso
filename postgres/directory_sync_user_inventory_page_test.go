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

func TestDirectoryUserInventoryDriftPageRejectsMissingServiceAndCursor(t *testing.T) {
	for _, service := range []*DirectoryUserSyncService{nil, {}} {
		page, err := service.ObserveInventoryDriftPage(context.Background(), DirectoryUserInventoryDriftRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(page, DirectoryUserInventoryDriftPage{}) {
			t.Fatal("an absent service disclosed an inventory page", err)
		}
		page, err = service.ContinueInventoryDriftPage(context.Background(), DirectoryUserInventoryDriftPageCursor{}, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(page, DirectoryUserInventoryDriftPage{}) {
			t.Fatal("an absent service or cursor disclosed an inventory successor", err)
		}
	}
}

func TestDirectoryUserInventoryDriftPageProtectsImplicitSerialization(t *testing.T) {
	for _, test := range []struct {
		value any
		want  string
	}{
		{DirectoryUserInventoryDriftPage{}, "sso.postgres.DirectoryUserInventoryDriftPage(redacted)"},
		{DirectoryUserInventoryDriftPageCursor{}, "sso.postgres.DirectoryUserInventoryDriftPageCursor(redacted)"},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if fmt.Sprintf(verb, test.value) != test.want {
				t.Fatal("inventory paging formatting disclosed original custody", verb)
			}
		}
		if _, err := json.Marshal(test.value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("inventory page custody was JSON serializable", err)
		}
		if _, err := test.value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("inventory page custody was text serializable", err)
		}
	}
}
