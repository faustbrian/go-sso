package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fixedSigner exposes public as its key and signs with the wrapped key from a
// zero reader, so the same input gives the same signature; failure is
// returned beside the signature when set.
type fixedSigner struct {
	key     *rsa.PrivateKey
	public  crypto.PublicKey
	failure error
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func (s fixedSigner) Public() crypto.PublicKey { return s.public }

func (s fixedSigner) Sign(_ io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	if s.key == nil {
		return nil, errors.New("no key")
	}
	signature, err := rsa.SignPSS(zeroReader{}, s.key, crypto.SHA256, digest, options.(*rsa.PSSOptions))
	if err != nil {
		return nil, err
	}
	return signature, s.failure
}

// The redirect signing key is an RSA key with a positive modulus of at least
// 2048 bits, at most 8192 bytes, and an odd exponent from 3.
func TestRedirectSigningKeyBounds(t *testing.T) {
	modulus := func(bits int) *big.Int {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		return n.SetBit(n, 0, 1)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := redirectSigningKey(ec); ok {
		t.Fatal("an ECDSA signer was accepted")
	}
	if _, ok := redirectSigningKey(fixedSigner{public: (*rsa.PublicKey)(nil)}); ok {
		t.Fatal("a signer with a typed nil RSA key was accepted")
	}
	for name, tc := range map[string]struct {
		key  *rsa.PublicKey
		want bool
	}{
		"8192-byte modulus": {&rsa.PublicKey{N: modulus(maximumRedirectBytes * 8), E: 65537}, true},
		"exponent three":    {&rsa.PublicKey{N: modulus(2048), E: 3}, true},
		"even exponent":     {&rsa.PublicKey{N: modulus(2048), E: 4}, false},
	} {
		if _, ok := redirectSigningKey(fixedSigner{public: tc.key}); ok != tc.want {
			t.Errorf("%s: accepted %t, want %t", name, ok, tc.want)
		}
	}
}

// A signature returned with an error is refused even when it verifies, and a
// redirect of exactly 8192 bytes is accepted while 8193 is refused.
func TestSignRedirectRequestBounds(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := url.URL{Scheme: "https", Host: "idp.example", Path: "/sso"}
	failing := fixedSigner{key: key, public: &key.PublicKey, failure: errors.New("backend failure after signing")}
	if _, err := signRedirectRequest(t.Context(), endpoint, "request", "", failing, &key.PublicKey); !errors.Is(err, ErrSigning) {
		t.Fatal("a signature returned with an error was used", err)
	}
	// The signed string excludes the endpoint (redirect.go:164-170) and the
	// signer is deterministic, so padding the endpoint path moves the result
	// length one byte at a time under a fixed signature.
	signer := fixedSigner{key: key, public: &key.PublicKey}
	sign := func(path string) (url.URL, error) {
		at := endpoint
		at.Path = path
		return signRedirectRequest(t.Context(), at, "request", "", signer, &key.PublicKey)
	}
	base, err := sign(endpoint.Path)
	if err != nil {
		t.Fatal(err)
	}
	exact := endpoint.Path + strings.Repeat("a", maximumRedirectBytes-len(base.String()))
	if result, err := sign(exact); err != nil || len(result.String()) != maximumRedirectBytes {
		t.Fatalf("a %d-byte redirect was refused: %v", len(result.String()), err)
	}
	if _, err := sign(exact + "a"); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a redirect of 8193 bytes was accepted", err)
	}
}

// Authentication request IDs and times accept their exact bounds; ID
// characters after the first take digits, hyphen and dot only.
func TestAuthnRequestBounds(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		request AuthnRequest
		want    bool
	}{
		"2048-byte ID": {AuthnRequest{ID: "_" + strings.Repeat("a", maximumEndpointBytes-1), IssuedAt: at}, true},
		"year 1":       {AuthnRequest{ID: "_id", IssuedAt: time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC)}, true},
		"year 9999":    {AuthnRequest{ID: "_id", IssuedAt: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}, true},
		"dot":          {AuthnRequest{ID: "_a.b", IssuedAt: at}, true},
		"other symbol": {AuthnRequest{ID: "_a$", IssuedAt: at}, false},
	} {
		if tc.request.valid() != tc.want {
			t.Errorf("%s: valid %t, want %t", name, !tc.want, tc.want)
		}
	}
	for _, c := range []byte("azAZ") {
		if !asciiLetter(c) {
			t.Errorf("%q is not a letter", c)
		}
	}
	for _, c := range []byte("09") {
		if !asciiDigit(c) {
			t.Errorf("%q is not a digit", c)
		}
	}
}

// SAML HTTPS URLs accept the printable range's ends and refuse a query byte
// outside it, which net/url keeps verbatim.
func TestSAMLHTTPSURLBytes(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://idp.example/!":     true,
		"https://idp.example/~":     true,
		"https://idp.example/x?a b": false,
	} {
		if _, ok := samlHTTPSURL(raw, maximumEndpointBytes, true); ok != want {
			t.Errorf("%q: accepted %t, want %t", raw, ok, want)
		}
	}
}

// Logout destinations take an approved host on a canonical port and refuse
// an empty port.
func TestSAMLLogoutDestinationPorts(t *testing.T) {
	allowed := map[string]struct{}{"idp.example": {}}
	for raw, want := range map[string]bool{
		"https://idp.example:8443/slo": true,
		"https://idp.example:/slo":     false,
	} {
		if validSAMLLogoutDestination(raw, allowed) != want {
			t.Errorf("%q: accepted %t, want %t", raw, !want, want)
		}
	}
}

// Logout hosts are 1..64 dotted DNS names of at most 253 bytes with labels of
// 1..63 letters, digits and inner hyphens, and a terminal label that is not
// numeric, hexadecimal included.
func TestSAMLLogoutDestinationHostBounds(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	many := func(n int) []string {
		names := make([]string, n)
		for i := range names {
			names[i] = "idp" + strconv.Itoa(i) + ".example"
		}
		return names
	}
	for name, tc := range map[string]struct {
		names []string
		want  bool
	}{
		"64 names":         {many(64), true},
		"65 names":         {many(65), false},
		"no names":         {nil, false},
		"a 253-byte name":  {[]string{name253}, true},
		"a 254-byte name":  {[]string{name253 + "b"}, false},
		"an undotted name": {[]string{"localhost"}, false},
	} {
		if _, err := samlLogoutDestinationHosts(tc.names); (err == nil) != tc.want {
			t.Errorf("%s: accepted %t, want %t", name, err == nil, tc.want)
		}
	}
	for host, want := range map[string]bool{
		label63 + ".example":  true,
		label63 + "a.example": false,
		"-a.example":          false,
		"a-.example":          false,
		"a..example":          false,
		"a_b.example":         false,
		"a.0":                 false,
		"a.9":                 false,
		"a.1a":                true,
		"a.0x0":               false,
		"a.0x9":               false,
		"a.0x5":               false,
		"a.0xf":               false,
		"a.0xg":               true,
	} {
		if validSAMLLogoutDNSName(host) != want {
			t.Errorf("%q: valid %t, want %t", host, !want, want)
		}
	}
}
