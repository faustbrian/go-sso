package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock/manual"
	"github.com/faustbrian/go-sso"
)

func samlMetadataRegistrationService() *ProviderService {
	clock, err := manual.New(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	if err != nil {
		panic(err)
	}
	return &ProviderService{config: ProviderServiceConfig{Clock: clock}}
}

func TestSAMLRegistrationImportsASubmittedDocumentAndPinsItsDigest(t *testing.T) {
	certificate := refreshCertificate(t, 21)
	document := refreshDocument("urn:example:idp", "https://idp.example/sso", certificate)
	before := bytes.Clone(document)
	spec, pin, err := samlMetadataRegistrationService().samlRegistrationIdP(t.Context(), sso.ProviderRegisterSamlRequest{IDPMetadata: document})
	digest := sha256.Sum256(before)
	if err != nil || spec.EntityID != "urn:example:idp" || spec.RedirectEndpoint != "https://idp.example/sso" ||
		len(spec.SigningCertificates) != 1 || !bytes.Equal(spec.SigningCertificates[0], certificate) || pin != hex.EncodeToString(digest[:]) {
		t.Fatal("submitted document did not become the IdP fields with its exact digest pinned", err)
	}
	if !bytes.Equal(document, before) {
		t.Fatal("registration import mutated the borrowed document")
	}
	explicit, err := sso.NewSAMLConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	if got, pin, err := samlMetadataRegistrationService().samlRegistrationIdP(t.Context(), sso.ProviderRegisterSamlRequest{Configuration: explicit}); err != nil || pin != "" || got.EntityID != spec.EntityID {
		t.Fatal("explicit fields gained a metadata pin or changed", err)
	}
}

func TestSAMLRegistrationRefusesAnUnusableSubmittedDocument(t *testing.T) {
	certificate := refreshCertificate(t, 22)
	valid := refreshDocument("urn:example:idp", "https://idp.example/sso", certificate)
	for name, document := range map[string][]byte{
		"malformed":    []byte(`<invalid>`),
		"no signer":    refreshDocument("urn:example:idp", "https://idp.example/sso"),
		"insecure sso": refreshDocument("urn:example:idp", "http://idp.example/sso", certificate),
		"expired":      bytes.ReplaceAll(valid, []byte("2027-01-01T00:00:00Z"), []byte("2026-12-21T12:00:00Z")),
		"no entity":    bytes.Replace(valid, []byte(` entityID="urn:example:idp"`), nil, 1),
	} {
		t.Run(name, func(t *testing.T) {
			spec, pin, err := samlMetadataRegistrationService().samlRegistrationIdP(t.Context(), sso.ProviderRegisterSamlRequest{IDPMetadata: document})
			if !errors.Is(err, sso.ErrInvalidInput) || pin != "" || spec.EntityID != "" {
				t.Fatal("unusable submitted metadata produced IdP fields or a pin", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, pin, err := samlMetadataRegistrationService().samlRegistrationIdP(ctx, sso.ProviderRegisterSamlRequest{IDPMetadata: valid}); !errors.Is(err, context.Canceled) || pin != "" {
		t.Fatal("cancellation lost its cause or produced a pin", err)
	}
}
