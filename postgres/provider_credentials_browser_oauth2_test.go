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

func TestProviderCredentialsOAuth2BrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderCredentialsOAuth2BrowserService{nil, {}} {
		out, err := service.ProviderCredentialsRotate(context.Background(), ProviderCredentialsBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
			t.Fatal("unselected OAuth2 browser service acquired credential authority", err)
		}
	}
}

func TestProviderCredentialsOAuth2BrowserCustodyCannotBeSerialized(t *testing.T) {
	service := &ProviderCredentialsOAuth2BrowserService{}
	if _, err := json.Marshal(service); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("OAuth2 browser credential custody acquired JSON representation", err)
	}
	if _, err := service.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("OAuth2 browser credential custody acquired text representation", err)
	}
	if got := fmt.Sprintf("%+v", service); !strings.Contains(got, "(redacted)") {
		t.Fatal("OAuth2 browser credential custody acquired diagnostic representation")
	}
}
