package postgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func refreshCertificate(t *testing.T, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func refreshDocument(entity, endpoint string, certificates ...[]byte) []byte {
	var keys bytes.Buffer
	for _, certificate := range certificates {
		fmt.Fprintf(&keys, `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, base64.StdEncoding.EncodeToString(certificate))
	}
	return fmt.Appendf(nil, `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s" validUntil="2027-01-01T00:00:00Z"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`, entity, keys.String(), endpoint)
}

func TestSAMLMetadataRefreshImportsOnlyApprovedExactOverlappingMetadata(t *testing.T) {
	old, next := refreshCertificate(t, 1), refreshCertificate(t, 2)
	current := providerSAMLConfiguration{IdP: sso.SAMLConfigurationSpec{EntityID: "urn:example:idp", RedirectEndpoint: "https://idp.example/sso", SigningCertificates: [][]byte{old}}, Origin: "https://sp.example", Mapping: sso.AttributeMappingSpec{Version: 4, SubjectClaim: "name_id"}, Domains: []string{"example.com"}}
	document := refreshDocument(current.IdP.EntityID, current.IdP.RedirectEndpoint, old, next)
	pin := sha256.Sum256(document)
	binding := sso.CredentialReferenceContext{ProviderID: "provider", ProviderVersion: 5, MetadataSHA256: pin, ExpiresAt: time.Date(2026, 12, 21, 12, 1, 0, 0, time.UTC)}
	approval := SAMLMetadataRefreshApproval{ProviderID: "provider", ProviderVersion: 5, SHA256: pin}
	updated, err := importSAMLMetadataRefresh(t.Context(), current, document, binding, approval)
	if err != nil {
		t.Fatal("approved overlapping refresh denied", err)
	}
	want := current
	want.IdP.SigningCertificates = [][]byte{old, next}
	want.MetadataSHA256 = hex.EncodeToString(pin[:])
	if !reflect.DeepEqual(updated, want) || !bytes.Equal(current.IdP.SigningCertificates[0], old) || len(current.IdP.SigningCertificates) != 1 {
		t.Fatal("refresh changed installed identity, endpoints, mapping, domains or original snapshot")
	}
	for _, scenario := range []string{"request pin only", "old version", "entity", "endpoint", "no overlap", "malformed", "expires before ingress"} {
		t.Run(scenario, func(t *testing.T) {
			input, scope, approved := bytes.Clone(document), binding, approval
			switch scenario {
			case "request pin only":
				approved.SHA256[0] ^= 1
			case "old version":
				approved.ProviderVersion--
			case "entity":
				input = refreshDocument("urn:other:idp", current.IdP.RedirectEndpoint, old, next)
			case "endpoint":
				input = refreshDocument(current.IdP.EntityID, "https://other.example/sso", old, next)
			case "no overlap":
				input = refreshDocument(current.IdP.EntityID, current.IdP.RedirectEndpoint, next)
			case "malformed":
				input = []byte(`<invalid>`)
			case "expires before ingress":
				input = bytes.ReplaceAll(document, []byte("2027-01-01T00:00:00Z"), []byte("2026-12-21T12:01:00Z"))
			}
			if scenario != "request pin only" && scenario != "old version" {
				scope.MetadataSHA256, approved.SHA256 = sha256.Sum256(input), sha256.Sum256(input)
			}
			out, err := importSAMLMetadataRefresh(t.Context(), current, input, scope, approved)
			if err == nil || !reflect.DeepEqual(out, providerSAMLConfiguration{}) {
				t.Fatal("invalid refresh produced installable metadata", err)
			}
		})
	}
}

func TestSAMLMetadataRefreshRequiresExplicitSelection(t *testing.T) {
	for _, service := range []*ProviderCredentialsService{nil, {}} {
		out, err := service.ProviderSAMLMetadataRefresh(t.Context(), ProviderSAMLMetadataRefreshRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(out, sso.ProviderCredentialsRotateResult{}) {
			t.Fatal("unselected refresh acquired native authority", err)
		}
	}
	request := ProviderSAMLMetadataRefreshRequest{ProviderID: "provider-private"}
	if got := fmt.Sprintf("%+v", request); strings.Contains(got, request.ProviderID) || !strings.Contains(got, "(redacted)") {
		t.Fatal("metadata refresh request leaked its diagnostic context")
	}
	if _, err := json.Marshal(request); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("metadata refresh acquired implicit JSON", err)
	}
	if _, err := request.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("metadata refresh acquired implicit text", err)
	}
}

func TestSAMLMetadataRefreshNativePreparationAuthenticatesDocumentAndApproval(t *testing.T) {
	payload, _, now, _ := providerLoginPayloadFixture(t)
	old, next := refreshCertificate(t, 11), refreshCertificate(t, 12)
	current := providerSAMLConfiguration{IdP: sso.SAMLConfigurationSpec{EntityID: "urn:example:idp", RedirectEndpoint: "https://idp.example/sso", SigningCertificates: [][]byte{old}}, Origin: "https://sp.example", Mapping: sso.AttributeMappingSpec{Version: 4, SubjectClaim: "name_id"}, Domains: []string{"example.com"}}
	document := refreshDocument(current.IdP.EntityID, current.IdP.RedirectEndpoint, old, next)
	binding := sso.CredentialReferenceContext{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", Protocol: "saml", Purpose: sso.SAMLIDPMetadataPurpose, ProviderVersion: 5, Generation: 6,
		Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: payload.KeyReference, IssuedAt: *now, ExpiresAt: now.Add(time.Minute), MetadataSHA256: sha256.Sum256(document)}
	aad, _ := binding.MetadataEncryptionContext()
	sealed, err := payload.Envelope.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: document, KeyReference: payload.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := sealed.MarshalBinary()
	reference, err := sso.NewSAMLIDPMetadataReference(t.Context(), payload.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	base := &ProviderService{config: ProviderServiceConfig{Envelope: payload.Envelope, KeyReference: payload.KeyReference}, samlOrigin: current.Origin, samlValidator: func(context.Context, string, string, [][]byte) error { return nil }}
	approval := SAMLMetadataRefreshApproval{ProviderID: binding.ProviderID, ProviderVersion: binding.ProviderVersion, SHA256: binding.MetadataSHA256}
	original := &ProviderCredentialsService{base: base, profile: ProviderCredentialsConfig{IngressKeyID: payload.KeyReference}}
	selected, err := original.WithSAMLMetadataRefresh(approval)
	if err != nil || original.metadataApproval != nil {
		t.Fatal("metadata selection changed the original service", err)
	}
	approval.SHA256[0] ^= 1
	proof := organization.DomainProof{TenantID: "tenant", OrganizationID: "organization", ClaimID: "claim", Domain: "example.com", ClaimVersion: 2, ProofVersion: 3, ObservedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	proofPlain, _ := json.Marshal(proof)
	proofAAD, _ := providerProofContext("saml", "tenant", "organization", "provider", 5)
	proofEnvelope, err := payload.Envelope.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: proofPlain, KeyReference: payload.KeyReference, Context: proofAAD})
	if err != nil {
		t.Fatal(err)
	}
	proofWire, _ := proofEnvelope.MarshalBinary()
	p := &ProviderCredentialsContributor{service: selected, ingress: metadataIngress{reference}, request: sso.ProviderCredentialsRotateRequest{ProviderID: "provider", ExpectedVersion: 5}}
	if err := p.prepareSAMLMetadataRefresh(t.Context(), current, proofWire); err != nil {
		t.Fatal("native reauthentication did not produce prepared metadata", err)
	}
	var installed providerSAMLConfiguration
	if json.Unmarshal(p.metadata, &installed) != nil || !reflect.DeepEqual(installed.IdP.SigningCertificates, [][]byte{old, next}) || len(p.enablementProof) == 0 {
		t.Fatal("native preparation lost approved pins or proof")
	}
	selected.profile.IngressKeyID = "other"
	if err := p.prepareSAMLMetadataRefresh(t.Context(), current, proofWire); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("foreign native ingress key reached metadata preparation", err)
	}
}

func TestSAMLMetadataRefreshRewrapsIdenticalProofWithoutRenewal(t *testing.T) {
	payload, _, now, _ := providerLoginPayloadFixture(t)
	binding := sso.CredentialReferenceContext{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ProviderVersion: 5}
	proof := organization.DomainProof{TenantID: "tenant", OrganizationID: "organization", ClaimID: "claim", Domain: "example.com", ClaimVersion: 2, ProofVersion: 3, ObservedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	plain, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	oldAAD, _ := providerProofContext("saml", binding.TenantID, binding.OrganizationID, binding.ProviderID, 5)
	sealed, err := payload.Envelope.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: payload.KeyReference, Context: oldAAD})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := sealed.MarshalBinary()
	base := &ProviderService{config: ProviderServiceConfig{Envelope: payload.Envelope, KeyReference: payload.KeyReference}}
	refreshed, err := rewrapEnablementProof(t.Context(), base, providerProtocolSAML, binding, wire)
	if err != nil {
		t.Fatal("active-provider proof could not follow exact metadata successor", err)
	}
	result, err := envelope.ParseEnvelope(refreshed)
	if err != nil {
		t.Fatal(err)
	}
	newAAD, _ := providerProofContext("saml", binding.TenantID, binding.OrganizationID, binding.ProviderID, 6)
	got, err := payload.Envelope.Decrypt(t.Context(), envelope.DecryptRequest{Envelope: result, Context: newAAD})
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("refresh changed original proof fields, issuance or expiry", err)
	}
	if _, err := payload.Envelope.Decrypt(t.Context(), envelope.DecryptRequest{Envelope: result, Context: oldAAD}); err == nil {
		t.Fatal("successor proof retained old-version authority")
	}
	for _, mutation := range []string{"version", "tenant", "provider"} {
		t.Run(mutation, func(t *testing.T) {
			changed := binding
			switch mutation {
			case "version":
				changed.ProviderVersion--
			case "tenant":
				changed.TenantID = "other"
			case "provider":
				changed.ProviderID = "other"
			}
			if out, err := rewrapEnablementProof(t.Context(), base, providerProtocolSAML, changed, wire); err == nil || len(out) != 0 {
				t.Fatal("foreign or stale proof became installable", err)
			}
		})
	}
}
