package sso_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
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

type panickingDiscovery struct{}

func (panickingDiscovery) DiscoverProvider(context.Context, string) (sso.DiscoverResult, error) {
	panic("owner failure detail")
}

// Discovery refuses a nil context, reports a cancelled caller, and turns a
// panicking owner into an unavailable result without its panic data.
func TestDiscoveryRefusalsAndOwnerPanic(t *testing.T) {
	service, err := sso.NewDiscoveryService(time.Second, panickingDiscovery{})
	if err != nil {
		t.Fatal(err)
	}
	request := sso.DiscoverRequest{EmailOrDomain: "person@example.com"}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := service.Discover(nil, request); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context discovered", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.Discover(ctx, request); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled caller discovered", err)
	}
	result, err := service.Discover(t.Context(), request)
	if !errors.Is(err, sso.ErrUnavailable) || result != (sso.DiscoverResult{}) || strings.Contains(err.Error(), "owner failure detail") {
		t.Fatal("a panicking owner was not unavailable", result, err)
	}
}

// A SAML attribute issuer with an empty authority, a start redirect whose path
// exceeds its bound, a zero route selection request and a truncated signing
// certificate frame are refused.
func TestBoundaryShapesAreRefused(t *testing.T) {
	if _, err := sso.NewVerifiedAttribute(sso.VerifiedAttributeSpec{Name: "email", Presence: sso.AttributeAbsent, Provenance: sso.AttributeProvenance{ProviderID: "provider", ProviderProfileVersion: 1, Issuer: "https:///issuer", Source: sso.AttributeSourceSAMLAssertion}}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an issuer with an empty authority was accepted", err)
	}
	transaction, now := protocolLoginTransaction(t)
	long := sso.ProtocolStartResult{Redirect: url.URL{Scheme: "https", Host: "issuer.example", Path: "/" + strings.Repeat("p", 9000)}, ExpiresAt: now.Add(30 * time.Second)}
	if err := long.ValidateFor(transaction, now, now.Add(time.Minute)); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a redirect path over the bound was accepted", err)
	}
	if _, err := sso.SelectDomainRoute(sso.DomainRouteRequest{}, "", nil, now); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero route request was selected", err)
	}
	if out, err := sso.DecodeSAMLIDPSigningCertificates([]byte{1, 2, 0, 0, 0, 1, 0xAA, 0, 0}); !errors.Is(err, sso.ErrInvalidInput) || out != nil {
		t.Fatal("a truncated certificate frame was decoded", err)
	}
	spec := samlRegistrationSpec()
	spec.RedirectEndpoint = "https://idp.example/SAML?tenant=a;b"
	if _, err := sso.NewSAMLConfiguration(spec); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a Redirect endpoint with an unparsable query was accepted", err)
	}
}

// Building a credential reference reports a cancellation at any of its
// checks with no reference.
func TestCredentialReferenceCancellationAtEveryCheck(t *testing.T) {
	service := newCredentialEnvelopeService(t)
	binding := credentialReferenceContext()
	wire := credentialEnvelope(t, service, binding)
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("the reference was never built")
		}
		reference, err := sso.NewEncryptedCredentialReference(&cancelsAfterChecks{Context: t.Context(), n: n}, service, wire, binding)
		if err == nil {
			return
		}
		if !errors.Is(err, context.Canceled) || reference.Context() != (sso.CredentialReferenceContext{}) {
			t.Fatal("a cancellation at check", n, "was reported as", err)
		}
	}
}
