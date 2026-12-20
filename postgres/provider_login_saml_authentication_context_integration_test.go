//go:build integration

package postgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

const nativeSAMLSelectedContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

func TestNativeSAMLSignedAuthenticationContextPreservesOriginalPolicyAndDeniesSubstitution(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	start := newSAMLStartFixtureWithBundle(t, nil, der)
	start.profiles[0].RequiredAuthenticationContext = nativeSAMLSelectedContext
	x := newNativeSAMLCallbackFixtureWithStart(t, start)
	f := start.start.enable.f
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	compose := func(profiles []ssopg.StaticSAMLLoginProfile, observed string) *ssopg.ProviderSAMLLoginCompletionService {
		t.Helper()
		owner, err := ssopg.NewProviderLoginServiceWithSAML(start.router, start.start.config, profiles, start.sign)
		if err != nil {
			t.Fatal(err)
		}
		completion, err := ssopg.NewProviderSAMLLoginCompletionService(owner, ssopg.ProviderSAMLLoginCompletionConfig{
			Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
			Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
			Verify: func(ctx context.Context, input ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedResponse, error) {
				if input.RequiredAuthenticationContext != nativeSAMLSelectedContext {
					t.Error("native verifier lost original installed exact class selection")
				}
				profile, err := saml.NewPOSTResponseProfile(saml.POSTResponseConfig{SPEntityID: input.SPEntityID,
					IdentityProviderEntityID: input.IdentityProviderEntityID, AssertionConsumerURL: input.AssertionConsumerURL,
					SigningCertificates: input.SigningCertificates, ClockSkew: time.Second})
				if err != nil {
					return ssopg.SAMLVerifiedResponse{}, err
				}
				profile, err = profile.WithAuthenticationContext(input.RequiredAuthenticationContext)
				if err != nil {
					return ssopg.SAMLVerifiedResponse{}, err
				}
				verified, err := profile.Validate(ctx, saml.POSTResponseInput{SAMLResponse: input.SAMLResponse, RequestID: input.RequestID,
					IssuedAt: input.IssuedAt, ExpiresAt: input.ExpiresAt, Now: input.Now})
				if err != nil {
					return ssopg.SAMLVerifiedResponse{}, err
				}
				evidence, err := verified.Evidence()
				if observed != nativeSAMLSelectedContext {
					// Simulate an incomplete configured verifier projection, not a
					// second signature or authority source. Native must fail closed.
					evidence.AuthenticationContextClassRef = observed
				}
				return ssopg.SAMLVerifiedResponse(evidence), err
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return completion
	}
	x.request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, start.inputs[0].RequestID, nativeSAMLCallbackIssuer)
	before, custody := nativeSAMLCallbackSuccessCounts(t, x), nativeSAMLCallbackPendingCustody(t, x)
	for _, observed := range []string{"urn:example:unselected:authentication", ""} {
		denied, err := compose(start.profiles, observed).SigninCallback(f.ctx, x.request)
		assertNativeSAMLCallbackWithholdsIssuance(t, denied)
		if !errors.Is(err, sso.ErrForbidden) || nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != custody {
			t.Fatal("missing or foreign signed class projection changed authority or original custody", err)
		}
	}
	changed := append([]ssopg.StaticSAMLLoginProfile(nil), start.profiles...)
	changed[0].RequiredAuthenticationContext = ""
	denied, err := compose(changed, nativeSAMLSelectedContext).SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, denied)
	if err == nil || nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != custody {
		t.Fatal("callback silently dropped original signed-context policy after configuration replacement", err)
	}
	x.completion = compose(start.profiles, nativeSAMLSelectedContext)
	got, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact signed context did not commit original linked-member session", err)
	}
	bearer, err := got.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := got.CSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	assertNativeSAMLCallbackCommit(t, x, got, bearer, csrf)
	after := nativeSAMLCallbackSuccessCounts(t, x)
	repeated, _ := x.completion.SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, repeated)
	if nativeSAMLCallbackSuccessCounts(t, x) != after {
		t.Fatal("terminal selected context replay repeated authority")
	}
}
