package sso_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/url"
	"testing"

	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// A start result that has already expired is refused even inside both
// cutoffs.
func TestProtocolStartResultRefusesItsOwnExpiry(t *testing.T) {
	transaction, now := protocolLoginTransaction(t)
	result := sso.ProtocolStartResult{
		Redirect:  url.URL{Scheme: "https", Host: "issuer.example.com", Path: "/authorize", RawQuery: "response_type=code&state=example"},
		ExpiresAt: now,
	}
	if err := result.ValidateFor(transaction, now, transaction.ExpiresAt); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an expired start result was accepted", err)
	}
}

// Metadata ingress needs both the SAML protocol and the metadata purpose.
func TestMetadataIngressNeedsTheSAMLProtocol(t *testing.T) {
	binding := credentialReferenceContext()
	binding.Purpose = sso.SAMLIDPMetadataPurpose
	binding.Generation = binding.ProviderVersion + 1
	binding.MetadataSHA256[0] = 1
	if _, err := binding.MetadataEncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an OIDC context took the metadata purpose", err)
	}
	if _, err := sso.NewSAMLIDPMetadataReference(t.Context(), newCredentialEnvelopeService(t), []byte{1}, binding); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an OIDC metadata reference was built", err)
	}
}

// A credential envelope of exactly 32768 bytes is accepted.
func TestCredentialReferenceAcceptsItsWireBound(t *testing.T) {
	service := newCredentialEnvelopeService(t)
	binding := credentialReferenceContext()
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	seal := func(size int) []byte {
		secret := make([]byte, size)
		if _, err := rand.Read(secret); err != nil {
			t.Fatal(err)
		}
		sealed, err := service.Encrypt(context.Background(), envelope.EncryptRequest{Plaintext: secret, KeyReference: binding.EnvelopeKeyID, Context: aad})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sealed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	overhead := len(seal(1)) - 1
	wire := seal(32768 - overhead)
	if len(wire) != 32768 {
		t.Fatalf("the envelope fixture has %d bytes", len(wire))
	}
	if _, err := sso.NewEncryptedCredentialReference(t.Context(), service, wire, binding); err != nil {
		t.Fatal("a 32768-byte envelope was refused", err)
	}
}

// Metadata ingress refuses a SAML context whose purpose is not metadata,
// even when the envelope authenticates under that context.
func TestMetadataIngressNeedsTheMetadataPurpose(t *testing.T) {
	service := newCredentialEnvelopeService(t)
	binding := credentialReferenceContext()
	binding.Protocol = "saml"
	binding.Purpose = sso.SAMLSigningCredentialPurpose
	wire := credentialEnvelope(t, service, binding)
	if _, err := binding.MetadataEncryptionContext(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a SAML signing-key context took the metadata purpose", err)
	}
	if _, err := sso.NewSAMLIDPMetadataReference(t.Context(), service, wire, binding); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a SAML signing-key envelope became a metadata reference", err)
	}
}

// fixedDataKeys hands out one known data key, so a test can seal its own
// payload under the exact envelope the service would decrypt.
type fixedDataKeys struct{ key []byte }

func (k fixedDataKeys) GenerateDataKey(_ context.Context, key string, _ envelope.Context) (envelope.DataKey, error) {
	return envelope.NewDataKey(bytes.Clone(k.key), []byte("wrapped-data-key"), key)
}

func (k fixedDataKeys) DecryptDataKey(context.Context, string, []byte, envelope.Context) ([]byte, error) {
	return bytes.Clone(k.key), nil
}

// An envelope that authenticates to an empty plaintext is refused: the
// envelope format admits a tag-only ciphertext even though Encrypt never
// produces one.
func TestCredentialReferenceRefusesAnEmptyPlaintext(t *testing.T) {
	key := make([]byte, envelope.DataKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(fixedDataKeys{key: key})
	if err != nil {
		t.Fatal(err)
	}
	binding := credentialReferenceContext()
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: []byte{1}, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// The header is 17 bytes; the key reference, wrapped key and 12-byte
	// nonce follow it, and the ciphertext runs to the end.
	nonceAt := 17 + int(binary.BigEndian.Uint16(wire[6:8])) + int(binary.BigEndian.Uint32(wire[8:12]))
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := wire[nonceAt : nonceAt+envelope.NonceSize]
	empty := append(bytes.Clone(wire[:nonceAt+envelope.NonceSize]), gcm.Seal(nil, nonce, nil, aad.AdditionalData())...)
	binary.BigEndian.PutUint32(empty[13:17], 16) // the GCM tag alone
	parsed, err := envelope.ParseEnvelope(empty)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := service.Decrypt(t.Context(), envelope.DecryptRequest{Envelope: parsed, Context: aad}); err != nil || len(plain) != 0 {
		t.Fatalf("the fixture does not decrypt to an empty plaintext: %d bytes, %v", len(plain), err)
	}
	if _, err := sso.NewEncryptedCredentialReference(t.Context(), service, empty, binding); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an empty decrypted credential was accepted", err)
	}
}
