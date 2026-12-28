package saml

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

// cancelsAfter reports cancellation once Err has been checked n times, as a
// caller cancelled between two of the verifier's checks.
type cancelsAfter struct {
	context.Context
	n      int32
	checks atomic.Int32
}

func (c *cancelsAfter) Err() error {
	if c.checks.Add(1) > c.n {
		return context.Canceled
	}
	return nil
}

func signatureFixtureKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The signature reader refuses every structural deviation from the profile
// before any digest or key check.
func TestSAMLSignatureRefusesStructuralDeviations(t *testing.T) {
	key := signatureFixtureKey(t)
	document := signedXMLFixture(t, xmlSignatureECDSAP256, key)
	pinned := []crypto.PublicKey{key.Public()}
	signatureOpen := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`
	for _, tc := range []struct{ name, original, adjusted string }{
		{"target without ID", ` ID="_response"`, ``},
		{"second signature", `</samlp:Response>`, signatureOpen + `</ds:Signature></samlp:Response>`},
		{"foreign signature part", `<ds:SignatureValue>`, `<ds:Object></ds:Object><ds:SignatureValue>`},
		{"signature method with an extra attribute", `<ds:SignatureMethod Algorithm=`, `<ds:SignatureMethod Id="extra" Algorithm=`},
		{"unsupported signature method", xmlSignatureECDSAP256, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
		{"reference with an extra attribute", `<ds:Reference URI=`, `<ds:Reference Type="urn:example" URI=`},
		{"transforms with an attribute", `<ds:Transforms>`, `<ds:Transforms Id="extra">`},
		{"transforms out of order", `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature">`, `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">`},
		{"digest that is not base64", `<ds:DigestValue>`, `<ds:DigestValue>!`},
		{"text inside the signature", `<ds:SignedInfo>`, `stray<ds:SignedInfo>`},
		{"processing instruction inside the signature", `<ds:SignedInfo>`, `<?pi data?><ds:SignedInfo>`},
		{"element inside the signature value", `<ds:SignatureValue>`, `<ds:SignatureValue><!--note-->`},
		{"signature value over the key size", `</ds:SignatureValue>`, strings.Repeat("A", 128) + `</ds:SignatureValue>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(document, tc.original) {
				t.Fatal("fixture lacks", tc.original)
			}
			changed := parseSignatureFixture(t, strings.Replace(document, tc.original, tc.adjusted, 1))
			if index, err := verifySAMLSignature(t.Context(), changed, pinned); !errors.Is(err, ErrInvalidSignature) || index != -1 {
				t.Fatal("a deviating signature was accepted", err)
			}
		})
	}
	if _, ok := readSAMLSignature(parseSignatureFixture(t, document).FirstChild().FirstChild()); ok {
		t.Fatal("a text node was read as a signed target")
	}
}

// Whitespace inside the signature value, a signature Id and a comment between
// signature parts are all allowed by the profile and still verify.
func TestSAMLSignatureAcceptsAllowedFormatting(t *testing.T) {
	key := signatureFixtureKey(t)
	document := signedXMLFixture(t, xmlSignatureECDSAP256, key)
	start := strings.Index(document, "<ds:SignatureValue>") + len("<ds:SignatureValue>")
	wrapped := document[:start+20] + "\n  " + document[start+20:]
	signatureOpen := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`
	withID := strings.Replace(wrapped, signatureOpen, `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sig-1"><!--signed by the IdP-->`, 1)
	if index, err := verifySAMLSignature(t.Context(), parseSignatureFixture(t, withID), []crypto.PublicKey{key.Public()}); err != nil || index != 0 {
		t.Fatal("allowed signature formatting was refused", err)
	}
}

// The verifier stops on a cancelled caller, before or during key checks, and
// refuses keys that cannot verify the signature's algorithm.
func TestSAMLSignatureCancellationAndKeyMismatch(t *testing.T) {
	key := signatureFixtureKey(t)
	node := parseSignatureFixture(t, signedXMLFixture(t, xmlSignatureECDSAP256, key))
	pinned := []crypto.PublicKey{key.Public()}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := verifySAMLSignature(ctx, node, pinned); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled caller was verified", err)
	}
	for _, n := range []int32{1, 2} {
		if index, err := verifySAMLSignature(&cancelsAfter{Context: t.Context(), n: n}, node, pinned); !errors.Is(err, context.Canceled) || index != -1 {
			t.Fatal("a caller cancelled during key checks was verified", n, err)
		}
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaOnly := []crypto.PublicKey{rsaKey.Public()}
	if _, err := verifySAMLSignature(t.Context(), node, rsaOnly); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("a P-256 signature was checked against an RSA-only key set", err)
	}
}
