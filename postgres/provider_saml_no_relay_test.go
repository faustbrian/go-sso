package postgres

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestProviderSAMLNoRelayPayloadRetainsInternalOneUseCustody(t *testing.T) {
	c, input, _, _ := providerLoginPayloadFixture(t)
	c.PKCEKeys, c.CurrentPKCEKey = nil, 0
	input.Protocol, input.ClientID = providerProtocolSAML, ""
	input.Issuer = "urn:example:enterprise:original"
	input.RedirectURI = "https://app.example/saml2/provider/acs"
	input.Command.OperationID, input.Command.SchemaID = "identity.sso.saml-start", "identity.sso.saml-start.v1"
	input.ExpiresAt = input.IssuedAt.Add(5 * time.Minute)
	input.SAMLOmitRelayState = true
	var signed url.URL
	var signCalls int
	wire, err := c.generateWithSAMLRedirect(t.Context(), input, 1, risk.PreparedAuthenticationAdmission{},
		func(_ context.Context, requestID string, issuedAt time.Time, relay string) (url.URL, error) {
			signCalls++
			if requestID != "_"+string(input.Command.CommandID) || !issuedAt.Equal(input.IssuedAt) || relay != "" {
				t.Fatal("selected no-relay signer lost the original request or received wire state")
			}
			signed = url.URL{Scheme: "https", Host: "enterprise.example", Path: "/saml", RawQuery: url.Values{
				"SAMLRequest": {"request"}, "SigAlg": {"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"}, "Signature": {"fixture-signature"},
			}.Encode()}
			return signed, nil
		})
	if err != nil {
		t.Fatal("selected no-relay preparation failed", err)
	}
	out, err := c.restore(t.Context(), input, 1, wire)
	if err != nil || out.State.stateDigest == ([32]byte{}) {
		t.Fatal("no-relay profile lost original state custody", err)
	}
	binding, err := out.State.binding.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	state, err := c.redirectState(t.Context(), input, binding)
	if err != nil || len(state.State) != 43 {
		t.Fatal("omitting wire state removed internal one-use state", err)
	}
	redirect, err := c.samlRedirect(t.Context(), input, binding)
	if err != nil || redirect != signed || redirect.Query().Has("RelayState") || signCalls != 1 {
		t.Fatal("no-relay recovery changed original signed wire", err)
	}
	plan, err := out.Issuance.Plan()
	if err != nil || len(plan.Grants) != 1 || string(plan.Grants[0].Purpose) != "identity.sso.saml-acs" {
		t.Fatal("omitting wire state bypassed original capability", err)
	}
	changed := input
	changed.SAMLOmitRelayState = false
	if _, err := c.restore(t.Context(), changed, 1, wire); err == nil {
		t.Fatal("no-relay custody could be restored as emitted-relay custody")
	}
}

func TestRetainedSAMLRedirectRequiresExactSelectedRelayShape(t *testing.T) {
	const base = "https://enterprise.example/saml?SAMLRequest=request&SigAlg=http%3A%2F%2Fwww.w3.org%2F2007%2F05%2Fxmldsig-more%23sha256-rsa-MGF1&Signature=fixture-signature"
	if _, err := parseRetainedSAMLRedirect(base, ""); err != nil {
		t.Fatal("selected absent relay was refused", err)
	}
	for _, candidate := range []struct{ wire, relay string }{
		{base, "original"},
		{base + "&RelayState=", ""},
		{base + "&RelayState=foreign", ""},
		{base + "&RelayState=foreign", "original"},
	} {
		if _, err := parseRetainedSAMLRedirect(candidate.wire, candidate.relay); err == nil {
			t.Fatal("retained redirect changed its exact selected relay shape")
		}
	}
}
