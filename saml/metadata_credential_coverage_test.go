package saml_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

func sloDocument(t *testing.T, endpoints string) []byte {
	t.Helper()
	key := metadataRSAKey(t, 2048)
	keys := importedMetadataKeys([][]byte{metadataCertificate(t, key, &key.PublicKey, 1)})
	return []byte(importedMetadataXML(importedMetadataRole(keys, endpoints+importedMetadataRedirect())))
}

const (
	sloRedirect = `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/logout"/>`
	sloPOST     = `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example/post"/>`
)

// Single-logout import refuses a nil context, endpoints with content, a
// noncanonical or zero port, an invalid approved host name and stray text in
// the role, and reports a cancellation at any of its checks.
func TestImportIDPMetadataWithSingleLogoutRefusals(t *testing.T) {
	hosts := []string{"idp.example"}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := saml.ImportIDPMetadataWithSingleLogout(nil, sloDocument(t, sloRedirect+sloPOST), importedIDPEntity, [32]byte{1}, importedMetadataNow(), hosts); !errors.Is(err, saml.ErrInvalidInput) {
		t.Fatal("a nil context imported metadata", err)
	}
	for name, tc := range map[string]struct {
		endpoints string
		hosts     []string
	}{
		"endpoint with content": {strings.Replace(sloRedirect, `/>`, `><md:Extensions></md:Extensions></md:SingleLogoutService>`, 1) + sloPOST, hosts},
		"zero port":             {strings.Replace(sloRedirect, "idp.example/", "idp.example:0/", 1) + sloPOST, hosts},
		"noncanonical port":     {strings.Replace(sloRedirect, "idp.example/", "idp.example:08443/", 1) + sloPOST, hosts},
		"invalid approved host": {sloRedirect + sloPOST, []string{"-idp.example"}},
		"text in the role":      {"stray text" + sloRedirect + sloPOST, hosts},
	} {
		t.Run(name, func(t *testing.T) {
			document := sloDocument(t, tc.endpoints)
			result, err := saml.ImportIDPMetadataWithSingleLogout(t.Context(), document, importedIDPEntity, sha256.Sum256(document), importedMetadataNow(), tc.hosts)
			if !errors.Is(err, saml.ErrInvalidInput) || result.Login.EntityID != "" || result.RedirectRequestURL != "" {
				t.Fatal("invalid logout metadata was imported", err)
			}
		})
	}
	document := sloDocument(t, sloRedirect+sloPOST)
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("import never completed")
		}
		result, err := saml.ImportIDPMetadataWithSingleLogout(&cancelsAfterChecks{Context: t.Context(), n: n}, document, importedIDPEntity, sha256.Sum256(document), importedMetadataNow(), hosts)
		if err == nil {
			if result.RedirectRequestURL != "https://idp.example/logout" {
				t.Fatal("the imported logout endpoint changed", result.RedirectRequestURL)
			}
			return
		}
		if !errors.Is(err, context.Canceled) || result.Login.EntityID != "" {
			t.Fatal("a cancellation at check", n, "was reported as", err)
		}
	}
}

// Metadata import reports a cancellation at any of its checks, and refuses
// stray text at the entity level.
func TestImportIDPMetadataCancellationAndStrayText(t *testing.T) {
	key := metadataRSAKey(t, 2048)
	keys := importedMetadataKeys([][]byte{metadataCertificate(t, key, &key.PublicKey, 1)})
	assertImportedXMLDenied(t, importedMetadataXML("stray text"+importedMetadataRole(keys, importedMetadataRedirect())))
	document := []byte(importedMetadataXML(importedMetadataRole(keys, importedMetadataRedirect())))
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("import never completed")
		}
		result, err := saml.ImportIDPMetadata(&cancelsAfterChecks{Context: t.Context(), n: n}, document, importedIDPEntity, sha256.Sum256(document), importedMetadataNow())
		if err == nil {
			if result.EntityID != importedIDPEntity {
				t.Fatal("the imported entity changed")
			}
			return
		}
		if !errors.Is(err, context.Canceled) || result.EntityID != "" {
			t.Fatal("a cancellation at check", n, "was reported as", err)
		}
	}
}

// rsaPKCS8 encodes a PKCS#8 RSA key whose inner fields are given verbatim, so
// malformed encodings reach the credential's shape check.
func rsaPKCS8(t *testing.T, inner []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, PrivateKey: inner})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func derInteger(t *testing.T, raw []byte) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: append([]byte{0x02, byte(len(raw))}, raw...)}
}

// Credential validation refuses an RSA key whose PKCS#1 body is not a
// sequence, whose exponent is even or too small, or whose integers are
// negative or non-minimally encoded.
func TestSPSigningCredentialRefusesMalformedRSAShapes(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	now := postResponseInput().IssuedAt.Truncate(time.Second)
	certificate := spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature)
	body := func(e asn1.RawValue, d *big.Int) []byte {
		inner, err := asn1.Marshal(struct {
			Version             int
			N                   *big.Int
			E                   asn1.RawValue
			D, P, Q, Dp, Dq, Qi *big.Int
		}{N: key.N, E: e, D: d, P: key.Primes[0], Q: key.Primes[1], Dp: key.Precomputed.Dp, Dq: key.Precomputed.Dq, Qi: key.Precomputed.Qinv})
		if err != nil {
			t.Fatal(err)
		}
		return inner
	}
	integer, err := asn1.Marshal(42)
	if err != nil {
		t.Fatal(err)
	}
	for name, private := range map[string][]byte{
		"body is not a sequence": rsaPKCS8(t, integer),
		"even exponent":          rsaPKCS8(t, body(derInteger(t, []byte{0x01, 0x00, 0x00}), key.D)),
		"exponent below three":   rsaPKCS8(t, body(derInteger(t, []byte{0x01}), key.D)),
		"negative exponent":      rsaPKCS8(t, body(derInteger(t, []byte{0x81}), key.D)),
		"non-minimal exponent":   rsaPKCS8(t, body(derInteger(t, []byte{0x00, 0x01, 0x00, 0x01}), key.D)),
		"negative operand":       rsaPKCS8(t, body(derInteger(t, []byte{0x01, 0x00, 0x01}), new(big.Int).Neg(key.D))),
	} {
		if _, err := saml.ValidateSPSigningCredential(t.Context(), spCredentialBundle(private, certificate), now); !errors.Is(err, saml.ErrInvalidInput) {
			t.Fatal("a credential with a", name, "was accepted", err)
		}
	}
}

// Encoding a credential and signing redirects with it report a cancellation
// at any of their checks with no output, and refuse an invalid logout request.
func TestSPSigningCredentialCancellationAtEveryCheck(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	private := spCredentialPKCS8(t, key)
	defer clear(private)
	now := postResponseInput().IssuedAt.Truncate(time.Second)
	certificate := spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature)
	bundle, err := saml.EncodeSPSigningCredential(t.Context(), private, certificate, now)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bundle)
	authn, err := saml.NewAuthnRedirectProfile(saml.AuthnRedirectConfig{SPEntityID: "https://identity.example/saml2/metadata", AssertionConsumerURL: "https://identity.example/saml2/test/acs", IdentityProviderURL: "https://idp.example/sso"})
	if err != nil {
		t.Fatal(err)
	}
	logout := newLogoutRedirectProfile(t)
	for name, run := range map[string]func(context.Context) error{
		"encode": func(ctx context.Context) error {
			encoded, err := saml.EncodeSPSigningCredential(ctx, private, certificate, now)
			if err != nil && encoded != nil {
				t.Fatal("a refused encoding returned bytes")
			}
			return err
		},
		"authn redirect": func(ctx context.Context) error {
			redirect, cutoff, err := authn.RedirectWithSPSigningCredential(ctx, saml.AuthnRequest{ID: "_request", IssuedAt: now}, bundle, now)
			if _, urlErr := redirect.URL(); err != nil && (urlErr == nil || !cutoff.IsZero()) {
				t.Fatal("a refused redirect disclosed a URL or cutoff")
			}
			return err
		},
		"logout redirect": func(ctx context.Context) error {
			redirect, cutoff, err := logout.RedirectWithSPSigningCredential(ctx, logoutRedirectRequest(), bundle, now)
			if _, urlErr := redirect.URL(); err != nil && (urlErr == nil || !cutoff.IsZero()) {
				t.Fatal("a refused redirect disclosed a URL or cutoff")
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for n := int32(0); ; n++ {
				if n > 1000 {
					t.Fatal("the operation never completed")
				}
				err := run(&cancelsAfterChecks{Context: t.Context(), n: n})
				if err == nil {
					return
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatal("a cancellation at check", n, "was reported as", err)
				}
			}
		})
	}
	invalid := logoutRedirectRequest()
	invalid.ID = ""
	if redirect, cutoff, err := logout.RedirectWithSPSigningCredential(t.Context(), invalid, bundle, now); !errors.Is(err, saml.ErrInvalidInput) || !cutoff.IsZero() {
		t.Fatal("an invalid logout request was signed", err)
	} else if _, err := redirect.URL(); err == nil {
		t.Fatal("a refused logout redirect carried a URL")
	}
}
