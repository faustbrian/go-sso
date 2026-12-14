package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestProviderDeletionBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderDeletionBrowserService{nil, {}} {
		out, err := service.ProviderDelete(context.Background(), sso.ProviderDeleteRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
			t.Fatal("unselected browser service acquired provider deletion authority", err)
		}
		out, err = service.RetryProviderDelete(context.Background(), sso.ProviderDeleteRequest{}, "")
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
			t.Fatal("unselected browser service acquired provider deletion retry authority", err)
		}
	}
}

func TestProviderDeletionBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{ProviderDeletionBrowserConfig{Network: "original-network"}, &ProviderDeletionBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser deletion custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser deletion custody acquired text representation", err)
		}
		if got := fmt.Sprintf("%+v", value); !strings.Contains(got, "(redacted)") || strings.Contains(got, "original-network") {
			t.Fatal("browser deletion custody acquired diagnostic representation")
		}
	}
}
