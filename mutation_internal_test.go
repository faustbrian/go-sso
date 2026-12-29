package sso

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// publicError maps a native error without a context to its public class.
func TestPublicErrorWithoutAContext(t *testing.T) {
	//glippy:ignore nil-context -- a missing context is the case under test
	if err := publicError(nil, ErrForbidden); !errors.Is(err, ErrForbidden) {
		t.Fatal("a forbidden error without a context was not mapped", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := publicError(ctx, ErrForbidden); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled context did not take precedence", err)
	}
}

// A route copy without its protocol has no bindings.
func TestDomainRouteWithoutAProtocolHasNoBindings(t *testing.T) {
	r := DomainRoute{Value: "provider-a", binding: DomainRouteBinding{ProviderID: "provider-a"}}
	if _, err := r.Bindings(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a route without a protocol produced bindings", err)
	}
}

// Enterprise token requests need both a grant and a key; either alone is
// refused.
func TestEnterpriseTokenRequestsNeedGrantAndKey(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("token-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := (RefreshEnterpriseToken{key: key}).Bindings(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a refresh without a grant produced bindings", err)
	}
	if _, _, err := (RevokeEnterpriseToken{key: key}).Bindings(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a revocation without a grant produced bindings", err)
	}
}

// Credential reference times span years 1 to 9999; year 0 and 10000 are
// refused.
func TestCredentialReferenceTimeYears(t *testing.T) {
	for year, want := range map[int]bool{0: false, 1: true, 9999: true, 10000: false} {
		at := time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC)
		if got := credentialReferenceTime(at); got != want {
			t.Fatalf("year %d: %t, want %t", year, got, want)
		}
	}
}

// Break-glass instants start after the epoch and run through year 9999.
func TestBreakGlassInstantBounds(t *testing.T) {
	for at, want := range map[time.Time]bool{
		time.Unix(0, 0).UTC():                            false,
		time.Unix(1, 0).UTC():                            true,
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC): true,
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC):     false,
	} {
		if got := breakGlassInstant(at); got != want {
			t.Fatalf("%v: %t, want %t", at, got, want)
		}
	}
}

// The identity endpoint is the same as another when only the default port's
// spelling differs, and differs when the host differs.
func TestOAuthRegistrationSameEndpoint(t *testing.T) {
	parse := func(raw string) url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	if !oauthRegistrationSameEndpoint(parse("https://idp.example/x"), parse("https://IDP.example:443/x")) {
		t.Fatal("an explicit default port made the endpoint independent")
	}
	if oauthRegistrationSameEndpoint(parse("https://idp.example/x"), parse("https://other.example/x")) {
		t.Fatal("another host with the same path counted as the same endpoint")
	}
}

// A boolean-verified proof needs both an email and a distinct verification
// claim.
func TestOAuthProofMappingNeedsEmailAndVerification(t *testing.T) {
	policy := IdentityProofPolicySpec{EmailVerification: OAuthEmailBooleanClaim}
	for name, mapping := range map[string]AttributeMappingSpec{
		"no email":        {SubjectClaim: "sub", VerifiedEmailClaim: "verified"},
		"no verification": {SubjectClaim: "sub", EmailClaim: "email"},
	} {
		if oauthProofMapping(policy, mapping) {
			t.Fatal(name, "was accepted")
		}
	}
	if !oauthProofMapping(policy, AttributeMappingSpec{SubjectClaim: "sub", EmailClaim: "email", VerifiedEmailClaim: "verified"}) {
		t.Fatal("a complete mapping was refused")
	}
}

// A proof policy keeps an issuer of exactly 2048 bytes.
func TestIdentityProofPolicyIssuerBound(t *testing.T) {
	spec := IdentityProofPolicySpec{Version: 1, Issuer: "https://" + strings.Repeat("i", 2048-len("https://")), SubjectKind: OAuthSubjectString, EmailVerification: OAuthEmailUnverified}
	if _, err := NewIdentityProofPolicy(spec); err != nil {
		t.Fatal("a 2048-byte issuer was refused", err)
	}
	spec.Issuer += "i"
	if _, err := NewIdentityProofPolicy(spec); err == nil {
		t.Fatal("a 2049-byte issuer was accepted")
	}
}

// An unparseable issuer is refused, not dereferenced.
func TestOIDCUserInfoPolicyRefusesAnUnparseableIssuer(t *testing.T) {
	p := OIDCUserInfoPolicy{endpoint: "https://idp.example/userinfo"}
	if err := p.ValidateIssuer("not a url"); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("an unparseable issuer was accepted", err)
	}
	if err := p.ValidateIssuer("https://idp.example"); err != nil {
		t.Fatal("the endpoint's own issuer was refused", err)
	}
}

// Issued observation admission refuses a zero duration and accepts one
// minute.
func TestAdmitIssuedDomainObservationDurationBounds(t *testing.T) {
	limiter, err := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	rate, err := ratelimit.NewService(limiter)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "issued-domain", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 10, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	base := testProofRequest()
	request, err := NewIssuedDomainProofRequest(IssuedDomainProofSpec{Claim: base.Claim(), ActorID: "actor", CommandID: base.CommandID(), Method: base.Method(), ChallengeDigest: base.ChallengeDigest(), IssuedAt: base.IssuedAt(), ExpiresAt: base.ExpiresAt(), OwnershipVersion: 1, Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	config := DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: 0, Rate: rate, Policy: policy}
	if err := AdmitIssuedDomainObservation(t.Context(), config, request, "192.0.2.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a zero admission duration was accepted", err)
	}
	config.MaximumDuration = time.Minute
	if err := AdmitIssuedDomainObservation(t.Context(), config, request, "192.0.2.1"); err != nil {
		t.Fatal("a one-minute admission duration was refused", err)
	}
}

// An observation of another request is not counted under this one.
func TestProjectDomainObservationResultNeedsItsOwnRequest(t *testing.T) {
	r := testProofRequest()
	other := testProofRequest()
	other.record.CommandID = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAg")
	at := r.record.IssuedAt.Add(time.Minute)
	observed, err := NewDomainProofObservation(other, DomainObservedMatch, at, at.Add(time.Minute), DomainSourceDNS)
	if err != nil {
		t.Fatal(err)
	}
	if method, class := ProjectDomainObservationResult(r, observed, nil); method != DomainProofDNS || class != DomainResultUnclassified {
		t.Fatal("another request's observation was counted", method, class)
	}
}
