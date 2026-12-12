package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func TestProviderEnableSAMLBrowserIntentSeparatesExactProtocol(t *testing.T) {
	p, _ := providerEnableBrowserUnitSelection(t)
	intent, err := p.service.providerEnableBrowserIntentForProtocol(*p.browserEnable, providerProtocolSAML)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := intent.Fields()
	var selected bool
	for _, field := range fields {
		if field.Name == "transport-profile" {
			selected = field.Value.Text == "original-cookie-static-saml-enable-v1"
		}
	}
	if !selected {
		t.Fatal("SAML browser enablement reused another protocol's transport intent")
	}
	for _, sibling := range []string{providerProtocolOIDC, providerProtocolOAuth2} {
		other, err := p.service.providerEnableBrowserIntentForProtocol(*p.browserEnable, sibling)
		got, _ := other.Fields()
		if err != nil || reflect.DeepEqual(got, fields) {
			t.Fatal("sibling protocol retained exact SAML browser intent", err)
		}
	}
	p.service.samlOrigin = "https://different-sp.example.com"
	other, err := p.service.providerEnableBrowserIntentForProtocol(*p.browserEnable, providerProtocolSAML)
	got, _ := other.Fields()
	if err != nil || reflect.DeepEqual(got, fields) {
		t.Fatal("changed deployment-owned SP origin retained original SAML intent", err)
	}
}

func TestProviderEnableSAMLBrowserCheckpointKeepsEarliestOriginalDeadline(t *testing.T) {
	for _, signerLifetime := range []time.Duration{10 * time.Second, time.Hour} {
		t.Run(signerLifetime.String(), func(t *testing.T) {
			p, saved := providerEnableBrowserUnitSelection(t)
			p.request.protocol = providerProtocolSAML
			p.admission.verified, p.admission.until = saved.Credential.ObservedAt, saved.Credential.ExpiresAt
			signerExpiry := p.admission.verified.Add(signerLifetime)
			checkpoint, err := p.newProviderEnableBrowserCheckpoint(providerEnablePredecessor{credentialGeneration: 1, signerExpiresAt: signerExpiry})
			binding, _ := checkpoint.Bindings()
			wantExpiry := saved.Credential.ExpiresAt
			if signerExpiry.Before(wantExpiry) {
				wantExpiry = signerExpiry
			}
			if err != nil || checkpoint.Protocol() != "saml" || binding.ExpiresAt != wantExpiry || binding.ObservedAt != saved.Credential.ObservedAt {
				t.Fatal("SAML readiness renewed or exceeded original admission/certificate expiry", err)
			}
			saved.Credential = binding
			wire, err := json.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			p.admission.verified = p.admission.until.Add(time.Hour)
			p.admission.until = p.admission.verified.Add(time.Minute)
			if _, err = p.decodeStoredProviderBinding(wire); err != nil || p.enable.credential != binding {
				t.Fatal("later retry admission renewed original bounded signer observation", err)
			}
		})
	}
}

func TestProviderEnableSAMLBrowserRejectsIncompleteSelectionAndRedactsCustody(t *testing.T) {
	if service, err := NewProviderEnableSAMLBrowserService(nil, ProviderServiceConfig{}, ProviderEnableSAMLBrowserConfig{}); !errors.Is(err, sso.ErrInvalidInput) || service != nil {
		t.Fatal("incomplete SAML selection acquired browser enablement authority", err)
	}
	value := ProviderEnableSAMLBrowserConfig{TrustedOrigin: "https://private.example.com"}
	if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("SAML browser custody acquired implicit JSON representation", err)
	}
	if _, err := value.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("SAML browser custody acquired implicit text representation", err)
	}
	if fmt.Sprintf("%+v", value) != "sso.postgres.ProviderEnableSAMLBrowserConfig(redacted)" {
		t.Fatal("SAML browser custody exposed trusted configuration in diagnostics")
	}
	p, _ := providerEnableBrowserUnitSelection(t)
	service := &ProviderEnableBrowserService{provider: p.service, protocol: providerProtocolSAML}
	if out, err := service.ProviderEnable(context.Background(), *p.browserEnable); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderEnableResult{}) {
		t.Fatal("registration without signer and disable selection acquired SAML enablement", err)
	}
}

func TestProviderEnableSAMLBrowserRestoresOriginalSignerCheckpointWithoutRenewal(t *testing.T) {
	p, saved := providerEnableBrowserUnitSelection(t)
	p.request.protocol = providerProtocolSAML
	wire, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.decodeStoredProviderBinding(wire); err != nil {
		t.Fatal("original SAML signer checkpoint was not restored", err)
	}
	if p.enable.request.CredentialCheckpoint.Protocol() != providerProtocolSAML || p.enable.credential != saved.Credential || p.enable.proof != saved.Proof || p.enable.request.Validate() != nil {
		t.Fatal("restoration reclassified or renewed original SAML signer checkpoint")
	}
	checkpoint, err := providerEnableBrowserCredentialCheckpoint(providerProtocolSAML, saved.Credential)
	if err != nil || checkpoint.Protocol() != "saml" {
		t.Fatal("SAML browser readiness did not use the SAML checkpoint owner", err)
	}
	if _, err := sso.NewSAMLCredentialCheckpoint(saved.Credential); err != nil {
		t.Fatal("fixture did not describe valid original SAML checkpoint custody", err)
	}
}
