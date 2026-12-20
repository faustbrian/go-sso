//go:build integration

package postgres_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func TestNativeSAMLNoRelayPreservesOriginalBrowserTrustAndOneUseReplay(t *testing.T) {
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
	start.profiles[0].OmitRelayState = true
	x := newNativeSAMLCallbackFixtureWithStart(t, start)
	f := start.start.enable.f
	if x.request.RelayState != "" || x.started.RedirectURI.Query().Has("RelayState") || start.inputs[0].RelayState != "" {
		t.Fatal("explicit no-relay start disclosed wire state")
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	x.completion, err = ssopg.NewProviderSAMLLoginCompletionService(start.start.service, ssopg.ProviderSAMLLoginCompletionConfig{
		Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
		Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
		Verify: func(ctx context.Context, input ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedResponse, error) {
			x.calls++
			profile, err := saml.NewPOSTResponseProfile(saml.POSTResponseConfig{SPEntityID: input.SPEntityID,
				IdentityProviderEntityID: input.IdentityProviderEntityID, AssertionConsumerURL: input.AssertionConsumerURL,
				SigningCertificates: input.SigningCertificates, ClockSkew: time.Second})
			if err != nil {
				return ssopg.SAMLVerifiedResponse{}, err
			}
			profile, err = profile.WithNameIDFormatPolicy(input.NameIDPolicy)
			if err != nil {
				return ssopg.SAMLVerifiedResponse{}, err
			}
			verified, err := profile.Validate(ctx, saml.POSTResponseInput{SAMLResponse: input.SAMLResponse, RequestID: input.RequestID,
				IssuedAt: input.IssuedAt, ExpiresAt: input.ExpiresAt, Now: input.Now})
			if err != nil {
				return ssopg.SAMLVerifiedResponse{}, err
			}
			evidence, err := verified.Evidence()
			return ssopg.SAMLVerifiedResponse(evidence), err
		},
	})
	if err != nil {
		t.Fatal("compose selected real SAML verifier", err)
	}
	x.request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, start.inputs[0].RequestID, nativeSAMLCallbackIssuer)
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongRequest, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	before, custody := nativeSAMLCallbackSuccessCounts(t, x), nativeSAMLCallbackPendingCustody(t, x)
	for _, denial := range []string{"missing-cookie", "foreign-cookie", "missing-request", "wrong-request", "wrong-issuer", "wrong-signature", "supplied-relay"} {
		t.Run(denial, func(t *testing.T) {
			request := x.request
			switch denial {
			case "missing-cookie":
				request.Browser.FlowCookie = authentication.BearerCredential{}
			case "foreign-cookie":
				request.Browser.FlowCookie = authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
			case "missing-request":
				request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, "", nativeSAMLCallbackIssuer)
			case "wrong-request":
				request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, "_"+string(wrongRequest), nativeSAMLCallbackIssuer)
			case "wrong-issuer":
				request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, start.inputs[0].RequestID, "urn:example:foreign-idp")
			case "wrong-signature":
				request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, wrongKey, start.inputs[0].RequestID, nativeSAMLCallbackIssuer)
			case "supplied-relay":
				request.RelayState = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			}
			got, err := x.completion.SigninCallback(f.ctx, request)
			assertNativeSAMLCallbackWithholdsIssuance(t, got)
			if err == nil || got.Completion.Outcome == identity.CommitOutcomeCommitted || nativeSAMLCallbackSuccessCounts(t, x) != before || nativeSAMLCallbackPendingCustody(t, x) != custody {
				t.Fatal("untrusted no-relay input changed original custody or authority", err)
			}
		})
	}
	rateRequest := x.request
	rateRequest.Browser.FlowID = ""
	source, err := x.completion.SigninCallbackRateSource(f.ctx, start.start.config.TenantID, rateRequest)
	if err != nil || source.FlowID != x.request.Browser.FlowID || source.TransactionID != x.callback || nativeSAMLCallbackSuccessCounts(t, x) != before {
		t.Fatal("non-authorizing request hint did not recover exact original browser quota context", err)
	}
	got, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.Replayed {
		t.Fatal("selected no-relay callback did not commit one original linked session", err)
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
		t.Fatal("terminal no-relay replay repeated authority")
	}
	journey := nativeSAMLRoleJourneyFixture{callback: x, key: key}
	journey.nextAttempt(t, "native-saml-no-relay-replay")
	x.request.SAMLResponse = nativeSAMLNoRelayResponse(t, x, key, start.inputs[len(start.inputs)-1].RequestID, nativeSAMLCallbackIssuer)
	before, custody = nativeSAMLCallbackSuccessCounts(t, x), nativeSAMLCallbackPendingCustody(t, x)
	replayed, err := x.completion.SigninCallback(f.ctx, x.request)
	assertNativeSAMLCallbackWithholdsIssuance(t, replayed)
	afterReplay, replayCustody := nativeSAMLCallbackSuccessCounts(t, x), nativeSAMLCallbackPendingCustody(t, x)
	if err == nil || replayed.Completion.Outcome == identity.CommitOutcomeCommitted || afterReplay != before || custody != "issued:issued:0:true" || replayCustody != "issued:released:0:true" {
		t.Fatalf("replay denial changed success effects or lost the known-noncommit unused-grant release: before=%v after=%v custody=%s; error=%v", before, afterReplay, replayCustody, err)
	}
}

func nativeSAMLNoRelayResponse(t *testing.T, x *nativeSAMLCallbackFixture, key *ecdsa.PrivateKey, requestID, issuerID string) string {
	t.Helper()
	original := x.start.inputs[len(x.start.inputs)-1]
	signer := nativeSAMLRoleJourneyFixture{key: key}
	now := time.Now().UTC().Truncate(time.Microsecond)
	issued, expires := now.Format(time.RFC3339Nano), now.Add(time.Minute).Format(time.RFC3339Nano)
	correlation := ""
	if requestID != "" {
		correlation = ` InResponseTo="` + requestID + `"`
	}
	issuer := `<a:Issuer>` + issuerID + `</a:Issuer>`
	assertionOpen := fmt.Sprintf(`<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" IssueInstant="%s" Version="2.0">`, nativeSAMLCallbackAssertionID, issued)
	content := `<a:Subject><a:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">` + nativeSAMLCallbackSubject + `</a:NameID>` +
		`<a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		fmt.Sprintf(`<a:SubjectConfirmationData%s NotOnOrAfter="%s" Recipient="%s"></a:SubjectConfirmationData>`, correlation, expires, original.AssertionConsumerURL) +
		`</a:SubjectConfirmation></a:Subject>` +
		fmt.Sprintf(`<a:Conditions NotBefore="%s" NotOnOrAfter="%s"><a:AudienceRestriction><a:Audience>%s</a:Audience></a:AudienceRestriction></a:Conditions>`, issued, expires, original.SPEntityID) +
		fmt.Sprintf(`<a:AuthnStatement AuthnInstant="%s" SessionIndex="native-saml-session-index"><a:AuthnContext><a:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement></a:Assertion>`, issued)
	assertion := assertionOpen + issuer + signer.signXML(t, nativeSAMLCallbackAssertionID, assertionOpen+issuer+content) + content
	responseOpen := fmt.Sprintf(`<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="%s" ID="%s"%s IssueInstant="%s" Version="2.0">`, original.AssertionConsumerURL, nativeSAMLCallbackResponseID, correlation, issued)
	responseIssuer := `<a:Issuer xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion">` + issuerID + `</a:Issuer>`
	responseContent := `<p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></p:StatusCode></p:Status>` + assertion + `</p:Response>`
	response := responseOpen + responseIssuer + signer.signXML(t, nativeSAMLCallbackResponseID, responseOpen+responseIssuer+responseContent) + responseContent
	return base64.StdEncoding.EncodeToString([]byte(response))
}
