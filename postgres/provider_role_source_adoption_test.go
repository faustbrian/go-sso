package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestProviderRoleSourceAdoptionRejectsMissingNativeOwner(t *testing.T) {
	if service, err := ssopg.NewProviderRoleSourceAdoptionService(nil, nil); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
		t.Fatal("adoption accepted an absent authenticated native owner", err)
	}
	for _, service := range []*ssopg.ProviderRoleSourceAdoptionService{nil, {}} {
		got, err := service.Adopt(context.Background(), ssopg.ProviderRoleSourceAdoptionRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || got.Adopted || got.Completion.Binding.CommandID != "" {
			t.Fatal("unselected adoption service admitted or disclosed a command", err)
		}
	}
}

func TestProviderRoleSourceAdoptionRedactsSensitiveTypes(t *testing.T) {
	values := []any{ssopg.ProviderRoleSourceAdoptionService{}, ssopg.ProviderRoleSourceAdoptionRequest{ProviderID: "private-provider"}, ssopg.ProviderRoleSourceAdoptionResult{Adopted: true}}
	for _, value := range values {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("adoption value permitted implicit sensitive serialization", err)
		}
		if got := fmt.Sprintf("%+v", value); got == "" || len(got) > 100 || got[len(got)-10:] != "(redacted)" {
			t.Fatal("adoption value did not retain bounded redacted formatting")
		}
	}
}
