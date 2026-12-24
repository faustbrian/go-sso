package saml_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso/saml"
)

func TestImportSubmittedIDPMetadataUsesTheDocumentsOwnDigestAndEntity(t *testing.T) {
	key := metadataRSAKey(t, 2048)
	certificate := metadataCertificate(t, key, &key.PublicKey, 1)
	document := []byte(importedMetadataXML(importedMetadataRole(importedMetadataKeys([][]byte{certificate}), importedMetadataRedirect())))
	before := bytes.Clone(document)
	result, digest, err := saml.ImportSubmittedIDPMetadata(t.Context(), document, importedMetadataNow())
	if err != nil {
		t.Fatal("submitted metadata was rejected", err)
	}
	if digest != sha256.Sum256(document) || result.EntityID != importedIDPEntity || result.RedirectEndpoint != importedIDPRedirect ||
		len(result.SigningCertificates) != 1 || !bytes.Equal(result.SigningCertificates[0], certificate) {
		t.Fatal("submitted import did not pin the exact bytes or keep the declared entity and fields")
	}
	if !bytes.Equal(document, before) {
		t.Fatal("submitted import mutated its borrowed document")
	}
	approved, err := saml.ImportIDPMetadata(t.Context(), document, importedIDPEntity, digest, importedMetadataNow())
	if err != nil || approved.EntityID != result.EntityID || approved.RedirectEndpoint != result.RedirectEndpoint || !bytes.Equal(approved.SigningCertificates[0], result.SigningCertificates[0]) {
		t.Fatal("submitted import differs from the approved import of the same bytes", err)
	}
}

func TestImportSubmittedIDPMetadataKeepsEveryImportRule(t *testing.T) {
	key := metadataRSAKey(t, 2048)
	certificate := metadataCertificate(t, key, &key.PublicKey, 1)
	valid := importedMetadataXML(importedMetadataRole(importedMetadataKeys([][]byte{certificate}), importedMetadataRedirect()))
	for name, document := range map[string][]byte{
		"empty":           nil,
		"oversized":       []byte(strings.Repeat(" ", (1<<20)+1)),
		"not metadata":    []byte(`<x/>`),
		"no entity":       []byte(strings.Replace(valid, ` entityID="HTTPS://idp.example/Entity%2fexact?realm=one&amp;service=saml"`, "", 1)),
		"no signing key":  []byte(importedMetadataXML(importedMetadataRole("", importedMetadataRedirect()))),
		"no redirect":     []byte(importedMetadataXML(importedMetadataRole(importedMetadataKeys([][]byte{certificate}), ""))),
		"two descriptors": []byte(importedMetadataXML(importedMetadataRole(importedMetadataKeys([][]byte{certificate}), importedMetadataRedirect()) + importedMetadataRole(importedMetadataKeys([][]byte{certificate}), importedMetadataRedirect()))),
		"not well formed": []byte(valid[:len(valid)-3]),
	} {
		t.Run(name, func(t *testing.T) {
			result, digest, err := saml.ImportSubmittedIDPMetadata(t.Context(), document, importedMetadataNow())
			if !errors.Is(err, saml.ErrInvalidInput) || digest != ([32]byte{}) || result.EntityID != "" || result.SigningCertificates != nil {
				t.Fatal("invalid submitted metadata produced a result or digest", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, digest, err := saml.ImportSubmittedIDPMetadata(ctx, []byte(valid), importedMetadataNow()); !errors.Is(err, context.Canceled) || digest != ([32]byte{}) {
		t.Fatal("cancellation lost its cause or produced a digest", err)
	}
	//glippy:ignore nil-context -- proves a nil context is refused
	if _, _, err := saml.ImportSubmittedIDPMetadata(nil, []byte(valid), importedMetadataNow()); !errors.Is(err, saml.ErrInvalidInput) {
		t.Fatal("nil context was accepted", err)
	}
}
