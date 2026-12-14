package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestProviderCredentialsBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderCredentialsBrowserService{nil, {}} {
		out, err := service.ProviderCredentialsRotate(context.Background(), ProviderCredentialsBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
			t.Fatal("unselected browser service acquired credential authority", err)
		}
	}
}

func TestProviderCredentialsBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{ProviderCredentialsBrowserConfig{Network: "original-network"}, &ProviderCredentialsBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("original browser credential custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("original browser credential custody acquired text representation", err)
		}
		if got := fmt.Sprintf("%+v", value); !strings.Contains(got, "(redacted)") || strings.Contains(got, "original-network") {
			t.Fatal("original browser credential custody acquired diagnostic representation")
		}
	}
}

func TestProviderCredentialsBrowserIntentRetainsOpaqueIngressWithoutCallerCommand(t *testing.T) {
	base := &ProviderService{updateOrganization: "organization", config: ProviderServiceConfig{PolicyID: "policy"}}
	service := &ProviderCredentialsService{base: base}
	r := sso.ProviderCredentialsRotateRequest{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ProviderID: "provider", ExpectedVersion: 2}
	direct, err := service.rotationIntent(r, []byte("opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	directFields, _ := direct.Fields()
	contextWire, _ := json.Marshal(r.CredentialReference.Context())
	credentialHash, contextHash := sha256.Sum256([]byte("opaque-credential")), sha256.Sum256(contextWire)
	want, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "organization"}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider"}},
		{Name: "command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.CommandID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "2"}},
		{Name: "credential", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: credentialHash[:]}},
		{Name: "credential-context", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: contextHash[:]}},
		{Name: "overlap", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "none"}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "policy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantFields, _ := want.Fields()
	if !reflect.DeepEqual(directFields, wantFields) {
		t.Fatal("original direct credentials intent bytes changed")
	}
	service.browserKey = true
	browser, err := service.rotationIntent(r, []byte("opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	browserFields, _ := browser.Fields()
	if reflect.DeepEqual(directFields, browserFields) {
		t.Fatal("browser credential intent shared the direct caller-command profile")
	}
	for _, field := range browserFields {
		if field.Name == "command" {
			t.Fatal("browser credential intent admitted a caller-selected command")
		}
	}
	r.CommandID = identity.CommandID("01ARZ3NDEKTSV4RRFFQ69G5FAW")
	retry, err := service.rotationIntent(r, []byte("opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	retryFields, _ := retry.Fields()
	if !reflect.DeepEqual(browserFields, retryFields) {
		t.Fatal("native command allocation changed original browser intent")
	}
	changed, err := service.rotationIntent(r, []byte("other-opaque-credential"))
	if err != nil {
		t.Fatal(err)
	}
	changedFields, _ := changed.Fields()
	if reflect.DeepEqual(browserFields, changedFields) {
		t.Fatal("different credential ingress retained original browser intent")
	}
}
