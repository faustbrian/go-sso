//go:build integration

package postgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// Replacing the IdP pins of a provider registered from a metadata document
// clears the document pin: the stored certificates no longer equal it.
func TestNativeSAMLIDPPinReplacementClearsTheMetadataPin(t *testing.T) {
	now := time.Now().UTC()
	certificates := make([][]byte, 2)
	for i := range certificates {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		certificates[i], err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	document := []byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + nativeSAMLCallbackIssuer + `">` +
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(certificates[0]) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/saml/redirect?tenant=enterprise"/></md:IDPSSODescriptor></md:EntityDescriptor>`)
	x := newProviderSAMLActivationFixtureRegisteredWith(t, discoveryFixtureTenant, nil, nil, func(r *sso.ProviderRegisterSamlRequest) {
		r.Configuration, r.IDPMetadata = sso.SAMLConfiguration{}, document
	}, certificates[0])
	read := func(version uint64) (pins [][]byte, pin string) {
		t.Helper()
		var wire []byte
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT COALESCE(metadata_configuration_envelope,configuration_envelope) FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
			string(x.proof.TenantID), string(x.proof.OrganizationID), x.request.ProviderID).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		sealed, err := envelope.ParseEnvelope(wire)
		if err != nil {
			t.Fatal(err)
		}
		aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(x.proof.TenantID), "organization": string(x.proof.OrganizationID),
			"provider": x.request.ProviderID, "protocol": "saml", "purpose": "static-configuration", "version": strconv.FormatUint(version, 10)})
		if err != nil {
			t.Fatal(err)
		}
		plain, err := x.config.Envelope.Decrypt(x.f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
		if err != nil {
			t.Fatal("stored SAML configuration is not readable", err)
		}
		var stored struct {
			IdP            sso.SAMLConfigurationSpec
			MetadataSHA256 string
		}
		if json.Unmarshal(plain, &stored) != nil {
			t.Fatal("decode stored SAML configuration")
		}
		return stored.IdP.SigningCertificates, stored.MetadataSHA256
	}
	digest := sha256.Sum256(document)
	if _, pin := read(2); pin != hex.EncodeToString(digest[:]) {
		t.Fatal("registration from a document did not keep its pin through SP credential installation")
	}
	base, err := x.service.WithSAMLRegistration("https://sso.example.com", func(ctx context.Context, issuer, endpoint string, pins [][]byte) error {
		return saml.ValidateRegistration(ctx, issuer, endpoint, pins)
	})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := nativeCredentialService(t, base).ProviderCredentialsRotate(x.f.ctx, nativeSAMLIDPPinRequest(t, x, 2, 3, certificates[1]))
	if err != nil || rotated.Version != 3 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("IdP pin replacement failed", err)
	}
	if pins, pin := read(3); pin != "" || len(pins) != 1 || string(pins[0]) != string(certificates[1]) {
		t.Fatal("IdP pin replacement kept a metadata pin for certificates the document does not contain")
	}
}
