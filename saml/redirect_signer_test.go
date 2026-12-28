package saml_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

type pointerSigner struct{ crypto.Signer }

func (s *pointerSigner) Public() crypto.PublicKey { return s.Signer.Public() }
func (s *pointerSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.Signer.Sign(r, d, o)
}

type funcSigner func() crypto.PublicKey

func (f funcSigner) Public() crypto.PublicKey { return f() }
func (funcSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("unused")
}

// A signer whose Public method would panic, a typed nil or an Ed25519 key of
// the wrong length, is refused as invalid input on every signing path.
func TestUnusableSignersAreRefused(t *testing.T) {
	signers := map[string]crypto.Signer{
		"nil RSA key":         (*rsa.PrivateKey)(nil),
		"nil ECDSA key":       (*ecdsa.PrivateKey)(nil),
		"nil Ed25519 key":     ed25519.PrivateKey(nil),
		"short Ed25519 key":   ed25519.PrivateKey(make([]byte, 16)),
		"nil pointer signer":  (*pointerSigner)(nil),
		"nil function signer": funcSigner(nil),
	}
	authn, err := saml.NewAuthnRedirectProfile(saml.AuthnRedirectConfig{SPEntityID: "https://identity.example/saml2/metadata", AssertionConsumerURL: "https://identity.example/saml2/test/acs", IdentityProviderURL: "https://idp.example/sso"})
	if err != nil {
		t.Fatal(err)
	}
	logout := newLogoutRedirectProfile(t)
	response := newPostResponseProfile(t, postResponseConfig())
	request := saml.AuthnRequest{ID: "_request", IssuedAt: time.Date(2026, 11, 23, 4, 5, 7, 0, time.UTC)}
	for name, signer := range signers {
		t.Run(name, func(t *testing.T) {
			if _, err := authn.Redirect(context.Background(), request, signer); !errors.Is(err, saml.ErrInvalidInput) {
				t.Fatal("an authn redirect used the signer", err)
			}
			if _, err := logout.Redirect(context.Background(), logoutRedirectRequest(), signer); !errors.Is(err, saml.ErrInvalidInput) {
				t.Fatal("a logout redirect used the signer", err)
			}
			result, err := response.Sign(context.Background(), postResponseInput(), signer)
			assertPostResponseDenied(t, result, err, saml.ErrInvalidInput)
		})
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authn.Redirect(context.Background(), request, &pointerSigner{Signer: key}); err != nil {
		t.Fatal("a valid pointer signer was refused", err)
	}
}
