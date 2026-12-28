package saml_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

// publicCancels cancels the caller when its public key is consulted, before
// the request is signed.
type publicCancels struct {
	*rsa.PrivateKey
	cancel context.CancelFunc
}

func (s publicCancels) Public() crypto.PublicKey { s.cancel(); return s.PrivateKey.Public() }
func (s publicCancels) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.PrivateKey.Sign(r, digest, opts)
}

func highEntropyPath(t *testing.T, n int) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	out := make([]byte, n)
	for i := range out {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out)
}

// The redirect profile refuses an invalid SP or consumer, a cancelled caller,
// a caller cancelled while the signer is consulted, a signer that is not a
// strong RSA key, and a wire URL over the redirect bound.
func TestAuthnRedirectRefusals(t *testing.T) {
	config := saml.AuthnRedirectConfig{SPEntityID: "https://identity.example/saml2/metadata", AssertionConsumerURL: "https://identity.example/saml2/test/acs", IdentityProviderURL: "https://idp.example/sso"}
	for name, mutate := range map[string]func(*saml.AuthnRedirectConfig){
		"SP entity ID": func(c *saml.AuthnRedirectConfig) { c.SPEntityID = "" },
		"consumer URL": func(c *saml.AuthnRedirectConfig) { c.AssertionConsumerURL = "http://identity.example/acs" },
	} {
		c := config
		mutate(&c)
		if _, err := saml.NewAuthnRedirectProfile(c); !errors.Is(err, saml.ErrInvalidInput) {
			t.Fatal("an invalid", name, "was accepted", err)
		}
	}
	profile, err := saml.NewAuthnRedirectProfile(config)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	request := saml.AuthnRequest{ID: "_request", IssuedAt: time.Date(2026, 11, 23, 4, 5, 7, 0, time.UTC)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := profile.Redirect(ctx, request, key); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled caller was redirected", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	if redirect, err := profile.Redirect(ctx, request, publicCancels{PrivateKey: key, cancel: cancel}); !errors.Is(err, context.Canceled) {
		t.Fatal("a caller cancelled while the signer was consulted was redirected", err)
	} else if _, err := redirect.URL(); err == nil {
		t.Fatal("a refused redirect carried a URL")
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, signer := range map[string]crypto.Signer{"1024-bit RSA": weak, "P-256": curve} {
		if _, err := profile.Redirect(t.Context(), request, signer); !errors.Is(err, saml.ErrInvalidInput) {
			t.Fatal("a", name, "signer was used", err)
		}
	}
	long := config
	long.IdentityProviderURL = "https://idp.example/" + highEntropyPath(t, 2000)
	long.AssertionConsumerURL = "https://identity.example/" + highEntropyPath(t, 1900)
	long.SPEntityID = "https://identity.example/" + highEntropyPath(t, 990)
	bounded, err := saml.NewAuthnRedirectProfile(long)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bounded.Redirect(t.Context(), saml.AuthnRequest{ID: "_" + highEntropyPath(t, 1500), IssuedAt: request.IssuedAt, RelayState: strings.Repeat("s", 80)}, key); !errors.Is(err, saml.ErrInvalidInput) {
		t.Fatal("a redirect over the wire bound was rendered", err)
	}
}
