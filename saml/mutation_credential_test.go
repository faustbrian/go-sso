package saml_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

// A certificate of exactly 20 KiB is the largest accepted, both when encoding
// and when validating the bundle; one byte more is refused.
func TestSPSigningCredentialCertificateSizeBound(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	privateDER := spCredentialPKCS8(t, key)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	exact := metadataSizedCertificate(t, key, 20<<10)
	bundle, err := saml.EncodeSPSigningCredential(t.Context(), privateDER, exact, now)
	if err != nil {
		t.Fatal("a 20 KiB certificate was refused", err)
	}
	if _, err := saml.ValidateSPSigningCredential(t.Context(), bundle, now); err != nil {
		t.Fatal("a bundle with a 20 KiB certificate did not validate", err)
	}
	over := metadataSizedCertificate(t, key, 20<<10+1)
	if bundle, err := saml.EncodeSPSigningCredential(t.Context(), privateDER, over, now); err != saml.ErrInvalidInput || bundle != nil {
		t.Fatal("a certificate past 20 KiB was encoded", err)
	}
}

// A 4096-bit key is the largest accepted modulus.
func TestSPSigningCredentialAcceptsA4096BitKey(t *testing.T) {
	key := spCredentialRSAKey(t, 4096)
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	certificate := spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature)
	if _, err := saml.EncodeSPSigningCredential(t.Context(), spCredentialPKCS8(t, key), certificate, now); err != nil {
		t.Fatal("a 4096-bit key was refused", err)
	}
}

// rsaKeyWithExponentThree builds a valid two-prime 2048-bit key with the
// smallest accepted public exponent, which GenerateKey never produces.
func rsaKeyWithExponentThree(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	e := big.NewInt(3)
	one := big.NewInt(1)
	for range 64 {
		p, err := rand.Prime(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != 2048 {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		d := new(big.Int).ModInverse(e, phi)
		if d == nil {
			continue
		}
		key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 3}, D: d, Primes: []*big.Int{p, q}}
		key.Precompute()
		if key.Validate() == nil {
			return key
		}
	}
	t.Fatal("could not build an exponent-3 key")
	return nil
}

// The smallest accepted public exponent is 3.
func TestSPSigningCredentialAcceptsExponentThree(t *testing.T) {
	key := rsaKeyWithExponentThree(t)
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	certificate := spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature)
	if _, err := saml.EncodeSPSigningCredential(t.Context(), spCredentialPKCS8(t, key), certificate, now); err != nil {
		t.Fatal("an exponent-3 key was refused", err)
	}
}

// A zero now is refused even beside a certificate whose validity starts at
// the zero instant, which the certificate window alone would admit.
func TestSPSigningCredentialRefusesAZeroNow(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zero-start-sp.example"},
		NotBefore: time.Time{}, NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(certificate)
	if err != nil || !parsed.NotBefore.IsZero() {
		t.Fatal("the fixture does not start at the zero instant", err)
	}
	if bundle, err := saml.EncodeSPSigningCredential(t.Context(), spCredentialPKCS8(t, key), certificate, time.Time{}); err != saml.ErrInvalidInput || bundle != nil {
		t.Fatal("a zero now was accepted", err)
	}
}
