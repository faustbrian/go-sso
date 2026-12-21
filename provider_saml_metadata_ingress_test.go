package sso_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func TestSAMLMetadataIngressBindsExactDocumentAndProviderContext(t *testing.T) {
	service := newCredentialEnvelopeService(t)
	document := []byte(`<EntityDescriptor entityID="urn:example:idp"/>`)
	binding := credentialReferenceContext()
	binding.Protocol, binding.Purpose = "saml", sso.SAMLIDPMetadataPurpose
	binding.Generation = binding.ProviderVersion + 1
	binding.MetadataSHA256 = sha256.Sum256(document)
	aad, err := binding.MetadataEncryptionContext()
	if err != nil {
		t.Fatal("explicit metadata ingress was rejected", err)
	}
	sealed, err := service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: document, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reference, err := sso.NewSAMLIDPMetadataReference(t.Context(), service, wire, binding)
	if err != nil || reference.Context() != binding || reference.ValidateAt(binding.IssuedAt) != nil {
		t.Fatal("exact ingress did not preserve its original context", err)
	}
	if _, err := sso.NewEncryptedCredentialReference(t.Context(), service, wire, binding); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("legacy credential factory admitted metadata for ordinary rotation", err)
	}
	if _, err := binding.EncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("legacy credential AAD path admitted metadata", err)
	}
	if reflect.TypeFor[sso.SAMLIDPMetadataReference]().ConvertibleTo(reflect.TypeFor[sso.EncryptedCredentialReference]()) {
		t.Fatal("metadata ingress can convert into legacy rotation input")
	}
	if !errors.Is(reference.ValidateAt(binding.ExpiresAt), sso.ErrForbidden) {
		t.Fatal("metadata reference renewed its ingress lifetime")
	}
	for _, field := range []string{"tenant", "organization", "provider", "version", "digest", "purpose"} {
		t.Run(field, func(t *testing.T) {
			changed := binding
			switch field {
			case "tenant":
				changed.TenantID = "other"
			case "organization":
				changed.OrganizationID = "other"
			case "provider":
				changed.ProviderID = "other"
			case "version":
				changed.ProviderVersion++
				changed.Generation++
			case "digest":
				changed.MetadataSHA256[0] ^= 1
			case "purpose":
				changed.Purpose = sso.SAMLIDPSigningCertificatesPurpose
				changed.MetadataSHA256 = [32]byte{}
			}
			if _, err := sso.NewSAMLIDPMetadataReference(t.Context(), service, wire, changed); err == nil {
				t.Fatal("changed ingress context authenticated original document")
			}
		})
	}
	// An authenticated envelope is not enough: its plaintext must match the
	// separately selected digest. XML validity and approval remain downstream.
	other, err := service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: []byte("different"), KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	otherWire, _ := other.MarshalBinary()
	if _, err := sso.NewSAMLIDPMetadataReference(t.Context(), service, otherWire, binding); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("metadata digest did not bind the authenticated plaintext", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sso.NewSAMLIDPMetadataReference(cancelled, service, wire, binding); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled metadata ingress was accepted", err)
	}
	if _, err := json.Marshal(reference); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("metadata reference acquired implicit JSON encoding", err)
	}
	if _, err := reference.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("metadata reference acquired implicit text encoding", err)
	}
	if got := fmt.Sprintf("%+v", reference); got != "sso.SAMLIDPMetadataReference(redacted)" {
		t.Fatal("metadata reference lost diagnostic redaction")
	}
	if got := slog.AnyValue(reference).Resolve().String(); got != "sso.SAMLIDPMetadataReference(redacted)" {
		t.Fatal("metadata reference lost structured-log redaction")
	}
	projected, err := reference.EncryptedEnvelope().MarshalBinary()
	if err != nil || !bytes.Equal(projected, wire) {
		t.Fatal("explicit metadata custody projection changed the encrypted document", err)
	}
}

func TestSAMLMetadataIngressRejectsUnselectedAndOversizedInput(t *testing.T) {
	service := newCredentialEnvelopeService(t)
	for _, size := range []int{1, sso.SAMLIDPMetadataMaximumBytes, sso.SAMLIDPMetadataMaximumBytes + 1} {
		document := bytes.Repeat([]byte("x"), size)
		binding := credentialReferenceContext()
		binding.Protocol, binding.Purpose = "saml", sso.SAMLIDPMetadataPurpose
		binding.Generation = binding.ProviderVersion + 1
		binding.MetadataSHA256 = sha256.Sum256(document)
		aad, err := binding.MetadataEncryptionContext()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: document, KeyReference: binding.EnvelopeKeyID, Context: aad})
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := sealed.MarshalBinary()
		_, err = sso.NewSAMLIDPMetadataReference(t.Context(), service, wire, binding)
		if (size > 0 && size <= sso.SAMLIDPMetadataMaximumBytes) != (err == nil) {
			t.Fatal("incorrect metadata plaintext bound", size, err)
		}
	}
	binding := credentialReferenceContext()
	binding.MetadataSHA256 = sha256.Sum256([]byte("not-selected"))
	if _, err := binding.EncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("ordinary credential accepted metadata-only context", err)
	}
	binding.Protocol, binding.Purpose, binding.Generation = "saml", sso.SAMLIDPMetadataPurpose, 2
	binding.MetadataSHA256 = [32]byte{}
	if _, err := binding.MetadataEncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("metadata ingress accepted an absent digest", err)
	}
	if _, err := sso.NewSAMLIDPMetadataReference(t.Context(), service, nil, binding); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("metadata ingress accepted an absent envelope", err)
	}
	var zero sso.SAMLIDPMetadataReference
	if !errors.Is(zero.ValidateAt(binding.IssuedAt), sso.ErrInvalidInput) {
		t.Fatal("zero metadata ingress acquired authority")
	}
	binding.MetadataSHA256 = sha256.Sum256([]byte("selected"))
	for _, version := range []uint64{0, 2, ^uint64(0)} {
		changed := binding
		changed.ProviderVersion = version
		if _, err := changed.MetadataEncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("metadata ingress accepted a nonsuccessor generation", version, err)
		}
	}
}

func TestSAMLMetadataIngressPreservesLegacyContextEncoding(t *testing.T) {
	binding := credentialReferenceContext()
	wire, err := json.Marshal(binding)
	if err != nil || strings.Contains(string(wire), "MetadataSHA256") {
		t.Fatal("metadata extension changed ordinary credential JSON", err)
	}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := envelope.NewContext(map[string]string{
		"owner": "sso/provider-credentials", "tenant": "tenant", "organization": "organization",
		"provider": "provider", "protocol": "oidc", "purpose": "client-secret",
		"generation": "1", "provider-version": "1", "audience": "identity.sso.provider.credentials-rotate",
		"key-id": "configured-key", "issued-at": "2026-11-22T08:00:00Z", "expires-at": "2026-11-22T08:01:00Z",
	})
	if err != nil || !bytes.Equal(aad.AdditionalData(), legacy.AdditionalData()) {
		t.Fatal("metadata extension changed ordinary credential AAD", err)
	}
}
