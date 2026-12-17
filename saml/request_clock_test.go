package saml

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"
)

// The coordinator may stamp the original request's IssuedAt on database time,
// which may lead the clock that reads Now.
func TestPOSTResponseAdmitsARequestStampedOnALeadingClock(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certTime := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: certTime.Add(-time.Hour), NotAfter: certTime.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	// The IdP's IssueInstant is compared with the request with the configured
	// skew; that external-clock check is not the one under test.
	profile, err := NewPOSTResponseProfile(POSTResponseConfig{SPEntityID: fixtureSP, IdentityProviderEntityID: fixtureIdP, AssertionConsumerURL: fixtureACS, SigningCertificates: [][]byte{cert}, ClockSkew: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 11, 23, 4, 0, 0, 0, time.UTC)
	input := POSTResponseInput{
		SAMLResponse: base64.StdEncoding.EncodeToString([]byte(signedResponseFixture(t, key, fixtureID, fixtureIdP, fixtureSP, fixtureACS, "_assertion", true))),
		// The IdP fixture issues its response at 04:00:30.
		RequestID: fixtureID, IssuedAt: issued.Add(30*time.Second + 100*time.Millisecond), Now: issued.Add(30 * time.Second), ExpiresAt: issued.Add(5 * time.Minute),
	}
	if _, err := profile.Validate(t.Context(), input); err != nil {
		t.Fatal("a request stamped 100ms ahead of Now was denied:", err)
	}
}

func TestSPProtocolAdapterAdmitsARequestStampedOnALeadingClock(t *testing.T) {
	config, _, _ := spProtocolAdapterFixture(t)
	clock := config.Clock.(*spAdapterClock)
	clock.now = config.Request.IssuedAt.Add(-100 * time.Millisecond)
	adapter, err := NewSPProtocolAdapter(config)
	if err != nil {
		t.Fatal("NewSPProtocolAdapter denied a request stamped 100ms ahead of its clock:", err)
	}
	if err := adapter.validAt(t.Context(), clock.now); err != nil {
		t.Fatal("the adapter denied a request stamped 100ms ahead of its clock:", err)
	}
}
