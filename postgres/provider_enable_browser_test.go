package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestProviderEnableBrowserRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderEnableBrowserService{nil, {}} {
		out, err := service.ProviderEnable(context.Background(), ProviderEnableBrowserRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || out.Provider.ID != "" || out.Completion.Binding.CommandID != "" {
			t.Fatal("unselected browser service acquired enablement authority", err)
		}
	}
}

func providerEnableBrowserUnitSelection(t *testing.T) (*ProviderContributor, storedProviderEnableBrowserBinding) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("browser-enable-original"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	r := ProviderEnableBrowserRequest{ProviderID: "provider", ExpectedVersion: 2, Domain: "example.com", Key: key}
	s := &ProviderService{authentication: organization.Authentication{TenantID: "tenant"}, updateOrganization: "organization", config: ProviderServiceConfig{PolicyID: "policy", PolicyVersion: 1}}
	p := &ProviderContributor{service: s, enable: &providerEnable{}, browserEnable: &r}
	saved := storedProviderEnableBrowserBinding{
		Binding:    providerStoredBinding{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV"},
		Credential: sso.CredentialCheckpointBinding{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ProviderVersion: 2, Generation: 1, ObservedAt: at, ExpiresAt: at.Add(20 * time.Second)},
		Proof:      organization.DomainProof{TenantID: "tenant", OrganizationID: "organization", ClaimID: "claim", Domain: "example.com", ClaimVersion: 1, ProofVersion: 1, Method: organization.DomainDNS, ObservedAt: at.Add(-time.Minute), ExpiresAt: at.Add(time.Hour)},
	}
	return p, saved
}

func TestProviderEnableBrowserValidatesStableSelectors(t *testing.T) {
	p, _ := providerEnableBrowserUnitSelection(t)
	original := *p.browserEnable
	if err := original.validate(); err != nil {
		t.Fatal("valid selector was rejected", err)
	}
	for _, change := range []func(*ProviderEnableBrowserRequest){
		func(r *ProviderEnableBrowserRequest) { r.ProviderID = "" },
		func(r *ProviderEnableBrowserRequest) { r.ExpectedVersion = 0 },
		func(r *ProviderEnableBrowserRequest) { r.ExpectedVersion = math.MaxUint64 },
		func(r *ProviderEnableBrowserRequest) { r.Domain = "EXAMPLE.COM" },
		func(r *ProviderEnableBrowserRequest) { r.Domain = "https://example.com" },
		func(r *ProviderEnableBrowserRequest) { r.Key = identity.IdempotencyKey{} },
	} {
		r := original
		change(&r)
		if !errors.Is(r.validate(), sso.ErrInvalidInput) {
			t.Fatal("invalid stable selector passed browser validation")
		}
	}
}

func TestProviderEnableBrowserIntentBindsSelectorsAndTrustedProfile(t *testing.T) {
	p, _ := providerEnableBrowserUnitSelection(t)
	r, s := *p.browserEnable, p.service
	original, err := s.providerEnableBrowserIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	otherKey, err := identity.NewIdempotencyKey([]byte("browser-enable-other-key"))
	if err != nil {
		t.Fatal(err)
	}
	r.Key = otherKey
	again, err := s.providerEnableBrowserIntent(r)
	got, _ := again.Fields()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("retry key became semantic readiness intent", err)
	}
	for _, boundary := range []string{"provider", "version", "domain", "organization", "policy-id", "policy-version", "profile"} {
		t.Run(boundary, func(t *testing.T) {
			candidate, selected := r, *s
			switch boundary {
			case "provider":
				candidate.ProviderID = "other-provider"
			case "version":
				candidate.ExpectedVersion++
			case "domain":
				candidate.Domain = "other.example.com"
			case "organization":
				selected.updateOrganization = "other-organization"
			case "policy-id":
				selected.config.PolicyID = "other-policy"
			case "policy-version":
				selected.config.PolicyVersion++
			case "profile":
				selected.config.Profile.Audience = "other-audience"
			}
			changed, err := selected.providerEnableBrowserIntent(candidate)
			fields, _ := changed.Fields()
			if err != nil || reflect.DeepEqual(fields, want) {
				t.Fatal("changed selector or trusted profile retained original semantic intent", err)
			}
		})
	}
}

func TestProviderEnableBrowserRestoresExactOriginalCheckpointMetadata(t *testing.T) {
	p, saved := providerEnableBrowserUnitSelection(t)
	wire, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	original, err := p.decodeStoredProviderBinding(wire)
	if err != nil || original != identity.CommandBinding(saved.Binding) || p.enable.credential != saved.Credential || p.enable.proof != saved.Proof || p.enable.request.Validate() != nil {
		t.Fatal("original checkpoint projection was not restored exactly", err)
	}
	if p.enable.credential.ObservedAt != saved.Credential.ObservedAt || p.enable.credential.ExpiresAt != saved.Credential.ExpiresAt {
		t.Fatal("checkpoint restoration renewed original observation")
	}
	for _, boundary := range []string{"noncanonical", "domain", "tenant", "organization", "provider", "version", "proof-version", "revoked"} {
		t.Run(boundary, func(t *testing.T) {
			candidate := saved
			switch boundary {
			case "domain":
				candidate.Proof.Domain = "other.example.com"
			case "tenant":
				candidate.Credential.TenantID = "other"
			case "organization":
				candidate.Credential.OrganizationID = "other"
			case "provider":
				candidate.Credential.ProviderID = "other"
			case "version":
				candidate.Credential.ProviderVersion++
			case "proof-version":
				candidate.Proof.ProofVersion = 0
			case "revoked":
				candidate.Proof.Revoked = true
			}
			payload, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if boundary == "noncanonical" {
				payload = append(payload, ' ')
			}
			if binding, err := p.decodeStoredProviderBinding(payload); !errors.Is(err, sso.ErrUnavailable) || binding != (identity.CommandBinding{}) {
				t.Fatal("inconsistent retained original checkpoint projection was accepted", err)
			}
			if p.enable.credential != saved.Credential || p.enable.proof != saved.Proof {
				t.Fatal("rejected checkpoint frame replaced original restored metadata")
			}
		})
	}
}

func TestProviderEnableBrowserRestoresTrustedOAuth2Checkpoint(t *testing.T) {
	p, saved := providerEnableBrowserUnitSelection(t)
	p.request.protocol = providerProtocolOAuth2
	wire, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.decodeStoredProviderBinding(wire); err != nil {
		t.Fatal("original OAuth2 checkpoint projection was not restored", err)
	}
	if p.enable.request.CredentialCheckpoint.Protocol() != providerProtocolOAuth2 || p.enable.credential != saved.Credential || p.enable.proof != saved.Proof {
		t.Fatal("trusted OAuth2 restoration reclassified the original checkpoint as OIDC")
	}
}

func TestProviderEnableBrowserOIDCIntentKeepsOriginalBytesAndSeparatesOAuth2(t *testing.T) {
	p, _ := providerEnableBrowserUnitSelection(t)
	r := *p.browserEnable
	profile := sha256.Sum256([]byte(`{"GlobalAuthorityID":"","PolicyNamespace":"","Audience":"","AuthenticationMethod":"","CredentialKind":0,"CredentialOwner":""}`))
	want, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "organization"}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider"}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "2"}},
		{Name: "domain", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "example.com"}},
		{Name: "transport-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-cookie-static-oidc-enable-v1"}},
		{Name: "admission-profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: profile[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "policy"}},
		{Name: "policy-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantFields, _ := want.Fields()
	for _, intent := range []func() (identity.RequestIntent, error){
		func() (identity.RequestIntent, error) { return p.service.providerEnableBrowserIntent(r) },
		func() (identity.RequestIntent, error) {
			return p.service.providerEnableBrowserIntentForProtocol(r, providerProtocolOIDC)
		},
	} {
		got, err := intent()
		fields, _ := got.Fields()
		if err != nil || !reflect.DeepEqual(fields, wantFields) {
			t.Fatal("original OIDC semantic fingerprint bytes changed", err)
		}
	}
	oauth, err := p.service.providerEnableBrowserIntentForProtocol(r, providerProtocolOAuth2)
	fields, _ := oauth.Fields()
	if err != nil || reflect.DeepEqual(fields, wantFields) {
		t.Fatal("OAuth2 selection reused the original OIDC intent", err)
	}
}

func TestProviderEnableBrowserCustodyCannotBeSerialized(t *testing.T) {
	for _, value := range []any{ProviderEnableBrowserConfig{}, ProviderEnableOAuth2BrowserConfig{}, &ProviderEnableBrowserService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser enablement custody acquired a JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("browser enablement custody acquired a text representation", err)
		}
		if got := fmt.Sprintf("%+v", value); got != "sso.postgres.ProviderEnableBrowserConfig(redacted)" && got != "sso.postgres.ProviderEnableOAuth2BrowserConfig(redacted)" && got != "sso.postgres.ProviderEnableBrowserService(redacted)" {
			t.Fatal("browser enablement custody has an unredacted diagnostic representation")
		}
	}
}

func TestProviderEnableBrowserRejectsIncompleteSelection(t *testing.T) {
	for _, config := range []ProviderEnableBrowserConfig{
		{},
		{CSRFKeys: []session.CSRFKey{{}}},
		{CSRFKeys: make([]session.CSRFKey, 5)},
	} {
		if service, err := NewProviderEnableBrowserService(nil, ProviderServiceConfig{}, config); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
			t.Fatal("incomplete browser selection acquired enablement service", err)
		}
	}
}

func TestProviderEnableBrowserDisclosureDenialDropsCommandBearingErrorDetails(t *testing.T) {
	for _, category := range []error{context.Canceled, context.DeadlineExceeded, sso.ErrForbidden, sso.ErrUnavailable} {
		err := fmt.Errorf("command detail: %w", category)
		if got := providerEnableBrowserDisclosureError(context.Background(), err); got != category {
			t.Fatal("browser disclosure denial retained an error chain or lost its bounded category")
		}
	}
	unknown := identity.UnknownCommitError{CommandID: "01ARZ3NDEKTSV4RRFFQ69G5FAV"}
	if got := providerEnableBrowserDisclosureError(context.Background(), unknown); got != sso.ErrUnavailable {
		t.Fatal("failed current browser admission exposed native command correlation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := providerEnableBrowserDisclosureError(ctx, unknown); got != context.Canceled {
		t.Fatal("cancelled browser disclosure returned a command-bearing native outcome")
	}
}
