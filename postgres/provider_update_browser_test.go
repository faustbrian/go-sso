package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

func TestProviderUpdateBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderUpdateBrowserService{nil, {}} {
		out, err := service.ProviderUpdate(context.Background(), ProviderUpdateBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || out.Provider.ID != "" {
			t.Fatal("unselected browser service acquired update authority", err)
		}
	}
}

func TestProviderUpdateIntentPreservesExplicitCommandAndOmitsBrowserCommand(t *testing.T) {
	r := sso.ProviderUpdateRequest{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ProviderID: "provider", ExpectedVersion: 7}
	s := &ProviderService{updateOrganization: "organization", config: ProviderServiceConfig{PolicyID: "policy"}}
	explicit, err := s.providerUpdateIntent(r, []byte("configuration"), false)
	if err != nil {
		t.Fatal(err)
	}
	fields, ok := explicit.Fields()
	digest := sha256.Sum256([]byte("configuration"))
	original, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "organization"}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider"}},
		{Name: "command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.CommandID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "policy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	originalFields, _ := original.Fields()
	if !ok || !reflect.DeepEqual(fields, originalFields) {
		t.Fatal("explicit native command correlation changed")
	}
	browser, err := s.providerUpdateIntent(r, []byte("configuration"), true)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := browser.Fields()
	var want []identity.FeatureField
	for _, field := range fields {
		if field.Name != "command" {
			want = append(want, field)
		}
	}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatal("browser semantic intent includes a client command or loses an update field")
	}
	r.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	again, err := s.providerUpdateIntent(r, []byte("configuration"), true)
	if err != nil {
		t.Fatal(err)
	}
	againFields, _ := again.Fields()
	if !reflect.DeepEqual(got, againFields) {
		t.Fatal("native command allocation changed browser semantic intent")
	}
}

func TestProviderUpdateBrowserCommandBindingUsesOnlyCoordinatorAdmission(t *testing.T) {
	const candidate identity.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	const winner identity.CommandID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	r := sso.ProviderUpdateRequest{}
	p := &ProviderContributor{service: &ProviderService{directoryBrowser: &directoryBrowserSession{}}, update: &r}
	p.bindProviderUpdateBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: candidate}})
	if p.request.CommandID != candidate || r.CommandID != candidate {
		t.Fatal("browser update did not bind the coordinator-allocated command")
	}
	p.bindProviderUpdateBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: winner}})
	if p.request.CommandID != winner || r.CommandID != winner {
		t.Fatal("racing candidate did not recover the retained winner command")
	}
	p.service.directoryBrowser = nil
	p.bindProviderUpdateBrowserCommand(kernel.RequestKeyPreparationBinding{Admission: kernel.RequestKeyAdmission{CommandID: candidate}})
	if p.request.CommandID != winner || r.CommandID != winner {
		t.Fatal("explicit native update command correlation was overwritten")
	}
}
