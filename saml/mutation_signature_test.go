package saml

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/knroy/go-xml/v2/xdm"
)

const (
	mutationTargetOpen  = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response">`
	mutationTargetBody  = `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">urn:example:approved-idp</saml:Issuer>`
	mutationTargetClose = `</samlp:Response>`
)

// resignedFixture signs a SignedInfo built from the profile's contents with
// change applied, so a deviation reaches the verifier with a signature that
// still verifies; only the profile checks can then refuse it. Attributes are
// written in canonical order and empty elements as start and end tags, so the
// literal is its own exclusive canonical form.
func resignedFixture(t *testing.T, key *ecdsa.PrivateKey, change func(string) string) string {
	t.Helper()
	const ns = `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
	digest := sha256.Sum256([]byte(mutationTargetOpen + mutationTargetBody + mutationTargetClose))
	contents := change(`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="` + xmlSignatureECDSAP256 + `"></ds:SignatureMethod>` +
		`<ds:Reference URI="#_response"><ds:Transforms>` +
		`<ds:Transform Algorithm="` + xmlEnvelopedTransform + `"></ds:Transform>` +
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="` + xmlDigestSHA256 + `"></ds:DigestMethod>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference>`)
	info := sha256.Sum256([]byte(`<ds:SignedInfo ` + ns + `>` + contents + `</ds:SignedInfo>`))
	r, s, err := ecdsa.Sign(rand.Reader, key, info[:])
	if err != nil {
		t.Fatal(err)
	}
	value := make([]byte, 64)
	r.FillBytes(value[:32])
	s.FillBytes(value[32:])
	return mutationTargetOpen + mutationTargetBody + `<ds:Signature ` + ns + `><ds:SignedInfo>` + contents +
		`</ds:SignedInfo><ds:SignatureValue>` + base64.StdEncoding.EncodeToString(value) + `</ds:SignatureValue></ds:Signature>` + mutationTargetClose
}

// Each profile deviation is refused even under a signature that verifies,
// and the structurally absent parts are refused without reading them.
func TestSAMLSignatureProfileRefusesResignedDeviations(t *testing.T) {
	key := signatureFixtureKey(t)
	pinned := []crypto.PublicKey{key.Public()}
	if index, err := verifySAMLSignature(t.Context(), parseSignatureFixture(t, resignedFixture(t, key, func(s string) string { return s })), pinned); err != nil || index != 0 {
		t.Fatal("the unchanged resigned fixture was refused", err)
	}
	replace := func(original, adjusted string) func(string) string {
		return func(s string) string {
			if !strings.Contains(s, original) {
				t.Fatal("fixture lacks", original)
			}
			return strings.Replace(s, original, adjusted, 1)
		}
	}
	for name, change := range map[string]func(string) string{
		"inclusive canonicalization":     replace(`xml-exc-c14n#"></ds:CanonicalizationMethod>`, `REC-xml-c14n-20010315"></ds:CanonicalizationMethod>`),
		"canonicalization omitted":       replace(`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>`, ``),
		"signature method attribute":     replace(`<ds:SignatureMethod Algorithm="`+xmlSignatureECDSAP256+`">`, `<ds:SignatureMethod Algorithm="`+xmlSignatureECDSAP256+`" Id="extra">`),
		"signature method unnamed":       replace(`<ds:SignatureMethod Algorithm="`+xmlSignatureECDSAP256+`">`, `<ds:SignatureMethod Id="extra">`),
		"reference to another ID":        replace(`URI="#_response"`, `URI="#_other"`),
		"reference without a URI":        replace(`<ds:Reference URI="#_response">`, `<ds:Reference Id="extra">`),
		"transforms with an attribute":   replace(`<ds:Transforms>`, `<ds:Transforms Id="extra">`),
		"reference without transforms":   replace(`<ds:Transforms><ds:Transform Algorithm="`+xmlEnvelopedTransform+`"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>`, ``),
		"other digest method":            replace(`xmlenc#sha256"></ds:DigestMethod>`, `xmlenc#sha512"></ds:DigestMethod>`),
		"digest method attribute":        replace(`xmlenc#sha256"></ds:DigestMethod>`, `xmlenc#sha256" Id="extra"></ds:DigestMethod>`),
		"digest method unnamed":          replace(`<ds:DigestMethod Algorithm="`+xmlDigestSHA256+`">`, `<ds:DigestMethod>`),
		"digest method other attribute":  replace(`<ds:DigestMethod Algorithm="`+xmlDigestSHA256+`">`, `<ds:DigestMethod Id="extra">`),
		"digest value with an attribute": replace(`<ds:DigestValue>`, `<ds:DigestValue Id="extra">`),
		"other first transform":          replace(`<ds:Transform Algorithm="`+xmlEnvelopedTransform+`">`, `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#base64">`),
		"single transform":               replace(`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>`, `</ds:Transforms>`),
	} {
		t.Run(name, func(t *testing.T) {
			changed := parseSignatureFixture(t, resignedFixture(t, key, change))
			if index, err := verifySAMLSignature(t.Context(), changed, pinned); !errors.Is(err, ErrInvalidSignature) || index != -1 {
				t.Fatal("a resigned deviation was accepted", index, err)
			}
		})
	}
}

// The Signature, SignedInfo and SignatureValue accept only an optional Id of
// at most 2048 NCName bytes: a 2048-byte Id verifies, while another attribute
// or an Id beside another attribute is refused.
func TestSAMLSignatureOptionalIDBounds(t *testing.T) {
	key := signatureFixtureKey(t)
	pinned := []crypto.PublicKey{key.Public()}
	document := resignedFixture(t, key, func(s string) string { return s })
	open := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`
	withAttributes := func(attributes string) string {
		return strings.Replace(document, open, `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" `+attributes+`>`, 1)
	}
	if index, err := verifySAMLSignature(t.Context(), parseSignatureFixture(t, withAttributes(`Id="i`+strings.Repeat("d", maximumEndpointBytes-1)+`"`)), pinned); err != nil || index != 0 {
		t.Fatal("a 2048-byte signature Id was refused", err)
	}
	for _, attributes := range []string{`Foo="bar"`, `Foo="bar" Id="sig"`} {
		if index, err := verifySAMLSignature(t.Context(), parseSignatureFixture(t, withAttributes(attributes)), pinned); !errors.Is(err, ErrInvalidSignature) || index != -1 {
			t.Fatalf("signature attributes %s were accepted: %v", attributes, err)
		}
	}
	if _, ok := readSAMLSignature(nil); ok {
		t.Fatal("a nil target was read")
	}
	withoutValue := document[:strings.Index(document, "<ds:SignatureValue>")] + `</ds:Signature>` + mutationTargetClose
	if index, err := verifySAMLSignature(t.Context(), parseSignatureFixture(t, withoutValue), pinned); !errors.Is(err, ErrInvalidSignature) || index != -1 {
		t.Fatal("a signature without a value was accepted", err)
	}
}

// Every refusal reports no key index, and the pinned key list holds one to
// five keys.
func TestSAMLSignatureRefusalsReportNoKey(t *testing.T) {
	key := signatureFixtureKey(t)
	node := parseSignatureFixture(t, resignedFixture(t, key, func(s string) string { return s }))
	others := make([]crypto.PublicKey, maximumPinnedSigningKeys)
	for i := range others {
		others[i] = signatureFixtureKey(t).Public()
	}
	five := append(append([]crypto.PublicKey{}, others[:maximumPinnedSigningKeys-1]...), key.Public())
	if index, err := verifySAMLSignature(t.Context(), node, five); err != nil || index != maximumPinnedSigningKeys-1 {
		t.Fatal("five pinned keys did not find the signer", index, err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	changed := parseSignatureFixture(t, strings.Replace(resignedFixture(t, key, func(s string) string { return s }), "approved-idp", "changed-idp", 1))
	for name, tc := range map[string]struct {
		ctx    context.Context
		target *xdm.Node
		keys   []crypto.PublicKey
		want   error
	}{
		"nil context":    {nil, nil, []crypto.PublicKey{key.Public()}, ErrInvalidSignature},
		"no keys":        {t.Context(), nil, nil, ErrInvalidSignature},
		"six keys":       {t.Context(), nil, append(append([]crypto.PublicKey{}, others...), key.Public()), ErrInvalidSignature},
		"canceled":       {canceled, nil, []crypto.PublicKey{key.Public()}, context.Canceled},
		"no usable key":  {t.Context(), nil, []crypto.PublicKey{rsaKey.Public()}, ErrInvalidSignature},
		"wrong key":      {t.Context(), nil, others[:1], ErrInvalidSignature},
		"changed target": {t.Context(), changed, []crypto.PublicKey{key.Public()}, ErrInvalidSignature},
	} {
		t.Run(name, func(t *testing.T) {
			target := node
			if tc.target != nil {
				target = tc.target
			}
			if index, err := verifySAMLSignature(tc.ctx, target, tc.keys); !errors.Is(err, tc.want) || index != -1 {
				t.Fatal("a refusal reported", index, err)
			}
		})
	}
}

// Key sizing accepts only the key type its algorithm names, an RSA modulus
// up to 64 KiB and an odd exponent from 3.
func TestSAMLSignatureKeyBytesBounds(t *testing.T) {
	ecKey := signatureFixtureKey(t).Public()
	if got := samlSignatureKeyBytes(xmlSignatureECDSAP256, ecKey); got != p256XMLSignatureBytes {
		t.Fatal("a P-256 key was sized", got)
	}
	if got := samlSignatureKeyBytes(SignatureAlgorithmRSAPSSSHA256, ecKey); got != 0 {
		t.Fatal("a P-256 key was sized for RSA-PSS", got)
	}
	modulus := func(bits int) *big.Int {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		return n.SetBit(n, 0, 1)
	}
	for name, tc := range map[string]struct {
		algorithm string
		key       *rsa.PublicKey
		want      int
	}{
		"2048-bit":             {SignatureAlgorithmRSAPSSSHA256, &rsa.PublicKey{N: modulus(2048), E: 65537}, 256},
		"64 KiB modulus":       {SignatureAlgorithmRSAPSSSHA256, &rsa.PublicKey{N: modulus(maximumCertificateBytes * 8), E: 65537}, maximumCertificateBytes},
		"exponent three":       {SignatureAlgorithmRSAPSSSHA256, &rsa.PublicKey{N: modulus(2048), E: 3}, 256},
		"even exponent":        {SignatureAlgorithmRSAPSSSHA256, &rsa.PublicKey{N: modulus(2048), E: 4}, 0},
		"RSA under P-256 name": {xmlSignatureECDSAP256, &rsa.PublicKey{N: modulus(2048), E: 65537}, 0},
		"modulus past 64 KiB":  {SignatureAlgorithmRSAPSSSHA256, &rsa.PublicKey{N: modulus(maximumCertificateBytes*8 + 1), E: 65537}, 0},
	} {
		if got := samlSignatureKeyBytes(tc.algorithm, tc.key); got != tc.want {
			t.Errorf("%s: sized %d, want %d", name, got, tc.want)
		}
	}
}

// The reader requires the profile's exact 32-byte digest even under a
// signature that verifies, refuses a nil node as an element, and a value
// whose strict base64 decode fails is refused rather than truncated.
func TestSAMLSignatureReaderValueShapes(t *testing.T) {
	key := signatureFixtureKey(t)
	short := resignedFixture(t, key, func(s string) string {
		start := strings.Index(s, "<ds:DigestValue>") + len("<ds:DigestValue>")
		end := strings.Index(s, "</ds:DigestValue>")
		return s[:start] + base64.StdEncoding.EncodeToString(make([]byte, 16)) + s[end:]
	})
	if _, ok := readSAMLSignature(parseSignatureFixture(t, short)); ok {
		t.Fatal("a 16-byte digest was read")
	}
	if samlElement(nil, xmlSignatureNamespace, "Signature") {
		t.Fatal("a nil node was an element")
	}
	// The final quantum's padding bits are nonzero, so the strict decode
	// fails after writing the first 30 bytes.
	valid := base64.StdEncoding.EncodeToString(make([]byte, 32))
	broken := valid[:len(valid)-2] + "B="
	document := `<v xmlns="urn:example">` + broken + `</v>`
	if value, ok := decodeSignatureValue(parseSignatureFixture(t, document), 32); ok || value != nil {
		t.Fatal("a value failing the strict decode was returned", len(value))
	}
}
