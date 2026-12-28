package saml_test

import (
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

// cancelsAfterChecks reports cancellation once Err has been checked n times.
type cancelsAfterChecks struct {
	context.Context
	n      int32
	checks atomic.Int32
}

func (c *cancelsAfterChecks) Err() error {
	if c.checks.Add(1) > c.n {
		return context.Canceled
	}
	return nil
}

// Signing a logout response, directly or with a native credential, reports a
// cancellation at any of its checks with no wire fields and no cutoff, and
// signs once every check has passed.
func TestLogoutPOSTResponseSigningCancellationAtEveryCheck(t *testing.T) {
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
	profile := newPostResponseProfile(t, postResponseConfig())
	for name, sign := range map[string]func(context.Context) (saml.SignedLogoutPOSTResponse, time.Time, error){
		"signer": func(ctx context.Context) (saml.SignedLogoutPOSTResponse, time.Time, error) {
			result, err := profile.Sign(ctx, postResponseInput(), key)
			return result, time.Time{}, err
		},
		"native credential": func(ctx context.Context) (saml.SignedLogoutPOSTResponse, time.Time, error) {
			return profile.SignWithSPSigningCredential(ctx, postResponseInput(), bundle, now)
		},
	} {
		t.Run(name, func(t *testing.T) {
			for n := int32(0); ; n++ {
				if n > 1000 {
					t.Fatal("signing never completed")
				}
				result, cutoff, err := sign(&cancelsAfterChecks{Context: t.Context(), n: n})
				if err == nil {
					if _, err := result.Fields(); err != nil {
						t.Fatal("a completed signing returned no fields", err)
					}
					return
				}
				assertPostResponseDenied(t, result, err, context.Canceled)
				if !cutoff.IsZero() {
					t.Fatal("a cancelled signing disclosed a cutoff")
				}
			}
		})
	}
}

// Signing refuses a status subcode outside the closed set and, through a
// native credential, an invalid response.
func TestLogoutPOSTResponseSigningRefusesInvalidResponses(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	profile := newPostResponseProfile(t, postResponseConfig())
	response := postResponseInput()
	response.Status = saml.LogoutPOSTStatus{Code: saml.LogoutStatusRequester, Subcode: "urn:example:status:unlisted"}
	result, err := profile.Sign(t.Context(), response, key)
	assertPostResponseDenied(t, result, err, saml.ErrInvalidInput)
	private := spCredentialPKCS8(t, key)
	defer clear(private)
	now := postResponseInput().IssuedAt.Truncate(time.Second)
	bundle, err := saml.EncodeSPSigningCredential(t.Context(), private, spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature), now)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bundle)
	invalid := postResponseInput()
	invalid.ID = ""
	result, cutoff, err := profile.SignWithSPSigningCredential(t.Context(), invalid, bundle, now)
	assertPostResponseDenied(t, result, err, saml.ErrInvalidInput)
	if !cutoff.IsZero() {
		t.Fatal("an invalid response disclosed a cutoff")
	}
}

// A logout redirect refuses an IdP URN that is not a valid URL.
func TestLogoutRedirectRefusesAnUnparsableIdPURN(t *testing.T) {
	config := logoutRedirectConfig()
	config.IdentityProviderEntityID = "urn:example:%zz"
	if _, err := saml.NewLogoutRedirectProfile(config); !errors.Is(err, saml.ErrInvalidInput) {
		t.Fatal("an unparsable IdP URN was accepted", err)
	}
}

// Invalid logout requests report both protocol and native invalid input.
func TestInvalidLogoutRequestErrorIdentities(t *testing.T) {
	err := error(saml.InvalidLogoutRequestError{})
	if err.Error() != "saml: invalid logout request" || !errors.Is(err, saml.ErrInvalidInput) {
		t.Fatal("the invalid logout request error lost its identity", err)
	}
}

// Reading the SP signing certificate reports a cancellation at any of its
// checks with no certificate and no cutoff.
func TestSPSigningCertificateCancellationAtEveryCheck(t *testing.T) {
	key := spCredentialRSAKey(t, 2048)
	private := spCredentialPKCS8(t, key)
	defer clear(private)
	now := postResponseInput().IssuedAt.Truncate(time.Second)
	bundle, err := saml.EncodeSPSigningCredential(t.Context(), private, spCredentialCertificate(t, key, &key.PublicKey, now, now.Add(time.Hour), x509.KeyUsageDigitalSignature), now)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bundle)
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("the certificate was never read")
		}
		der, cutoff, err := saml.SPSigningCertificate(&cancelsAfterChecks{Context: t.Context(), n: n}, bundle, now)
		if err == nil {
			if len(der) == 0 || !cutoff.Equal(now.Add(time.Hour)) {
				t.Fatal("the certificate or its cutoff changed")
			}
			return
		}
		if !errors.Is(err, context.Canceled) || !cutoff.IsZero() {
			t.Fatal("a cancellation at check", n, "disclosed a cutoff", cutoff, err)
		}
	}
}
