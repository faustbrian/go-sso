package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestProviderDisableBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderDisableBrowserService{nil, {}} {
		for _, disable := range []func(context.Context, sso.ProviderDisableRequest) (sso.ProviderDisableResult, error){service.ProviderDisable, service.ProviderDisableOAuth2} {
			out, err := disable(context.Background(), sso.ProviderDisableRequest{})
			if !errors.Is(err, sso.ErrInvalidInput) || out.Disabled || out.Deleted || out.Completion.Binding.CommandID != "" {
				t.Fatal("unselected browser service acquired disable authority", err)
			}
		}
	}
}

func TestProviderDisableBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{ProviderDisableBrowserConfig{}, &ProviderDisableBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser disable custody acquired a JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser disable custody acquired a text representation", err)
		}
		if got := fmt.Sprintf("%+v", value); got != "sso.postgres.ProviderDisableBrowserConfig(redacted)" && got != "sso.postgres.ProviderDisableBrowserService(redacted)" {
			t.Fatal("browser disable custody has an unredacted diagnostic representation")
		}
	}
}
