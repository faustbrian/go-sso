package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestProviderCredentialsSAMLBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderCredentialsSAMLBrowserService{nil, {}} {
		out, err := service.ProviderCredentialsRotate(context.Background(), ProviderCredentialsBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
			t.Fatal("unselected SAML browser service acquired signing-credential authority", err)
		}
	}
	if service, err := NewProviderCredentialsSAMLBrowserService(nil, ProviderServiceConfig{}, ProviderCredentialsSAMLBrowserConfig{}); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
		t.Fatal("incomplete SAML selection acquired browser credential authority", err)
	}
}

func TestProviderCredentialsSAMLBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{
		ProviderCredentialsSAMLBrowserConfig{TrustedOrigin: "https://private-sp.example.com"},
		&ProviderCredentialsSAMLBrowserService{},
	} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("SAML browser signing custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("SAML browser signing custody acquired text representation", err)
		}
		want := "sso.postgres.ProviderCredentialsSAMLBrowserService(redacted)"
		if _, config := value.(ProviderCredentialsSAMLBrowserConfig); config {
			want = "sso.postgres.ProviderCredentialsSAMLBrowserConfig(redacted)"
		}
		if fmt.Sprintf("%+v", value) != want {
			t.Fatal("SAML browser signing custody acquired diagnostic representation")
		}
	}
}
