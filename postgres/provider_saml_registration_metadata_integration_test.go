//go:build integration

package postgres_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func submittedSAMLMetadata(t *testing.T, entity, redirect string) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	document := []byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + entity + `">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(der) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + redirect + `"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`)
	return document, der
}

// A submitted IdP metadata document registers the same disabled provider as
// explicit fields would, with the document's digest pinned on the stored
// configuration. Changing the endpoint later clears the pin.
func TestNativeSAMLProviderRegistrationFromSubmittedMetadataPinsItsDigest(t *testing.T) {
	f, legacy, config := newProviderFixtureWithUpdates(t, false)
	installSAMLProviderCredentialHistory(t, f)
	service, err := legacy.WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	const entity, redirect = "urn:example:submitted-idp", "https://idp.example.com/saml/redirect"
	document, der := submittedSAMLMetadata(t, entity, redirect)
	request := providerSAMLRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	request.Configuration, request.IDPMetadata = sso.SAMLConfiguration{}, document
	created, err := service.ProviderRegisterSaml(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || created.Provider.Protocol != "saml" || created.Provider.Enabled || created.Provider.Version != 1 {
		t.Fatal("submitted metadata did not register one disabled SAML provider", err)
	}
	type stored struct {
		IdP            sso.SAMLConfigurationSpec
		Origin         string
		MetadataSHA256 string
	}
	read := func(version string) stored {
		t.Helper()
		var wire []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(metadata_configuration_envelope,configuration_envelope) FROM sso_providers.providers WHERE provider_id=$1`, created.Provider.ID).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		aad, _ := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": "org-test-basic", "organization": request.OrganizationID, "provider": created.Provider.ID, "protocol": "saml", "purpose": "static-configuration", "version": version})
		sealed, err := envelope.ParseEnvelope(wire)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
		if err != nil {
			t.Fatal("stored SAML configuration is not readable", err)
		}
		var out stored
		if json.Unmarshal(plain, &out) != nil {
			t.Fatal("decode stored SAML configuration")
		}
		return out
	}
	digest := sha256.Sum256(document)
	want := stored{IdP: sso.SAMLConfigurationSpec{EntityID: entity, RedirectEndpoint: redirect, SigningCertificates: [][]byte{der}}, Origin: "https://sso.example.com", MetadataSHA256: hex.EncodeToString(digest[:])}
	if got := read("1"); !reflect.DeepEqual(got, want) {
		t.Fatal("stored configuration lost the imported fields or the document pin")
	}
	if replay, err := service.ProviderRegisterSaml(f.ctx, request); err != nil || !reflect.DeepEqual(replay, created) {
		t.Fatal("original keyed retry of submitted metadata did not recover the exact registration", err)
	}
	other, _ := submittedSAMLMetadata(t, entity, redirect)
	changed := request
	changed.IDPMetadata = other
	if rejected, err := service.ProviderRegisterSaml(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || rejected.Provider.ID != "" {
		t.Fatal("a different document under the original key replaced registration intent", err)
	}
	invalid := request
	invalid.CommandID, invalid.IDPMetadata = commandID(t), []byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:x"/>`)
	invalid.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("submitted-metadata-without-role"))
	if err != nil {
		t.Fatal(err)
	}
	if rejected, err := service.ProviderRegisterSaml(f.ctx, invalid); !errors.Is(err, sso.ErrInvalidInput) || rejected.Provider.ID != "" {
		t.Fatal("metadata without a usable IdP role registered a provider", err)
	}
	bound, err := service.ForOrganization(request.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	mappingOnly := samlProviderUpdateRequest(t, created.Provider.ID, 1, 4, redirect, "name_id", "submitted-metadata-mapping")
	if updated, err := bound.ProviderUpdate(f.ctx, mappingOnly); err != nil || updated.Provider.Version != 2 {
		t.Fatal("mapping-only update failed", err)
	}
	if got := read("2"); got.MetadataSHA256 != want.MetadataSHA256 {
		t.Fatal("a mapping-only update dropped the pin although the IdP fields still equal the document")
	}
	moved := samlProviderUpdateRequest(t, created.Provider.ID, 2, 5, "https://idp.example.com/saml/moved", "name_id", "submitted-metadata-endpoint")
	if updated, err := bound.ProviderUpdate(f.ctx, moved); err != nil || updated.Provider.Version != 3 {
		t.Fatal("endpoint update failed", err)
	}
	if got := read("3"); got.MetadataSHA256 != "" || got.IdP.RedirectEndpoint != "https://idp.example.com/saml/moved" {
		t.Fatal("an endpoint update kept a pin for a document the fields no longer match")
	}
}
