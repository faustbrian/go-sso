package saml_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/faustbrian/go-sso/saml"
)

func ExamplePOSTResponseProfile_WithAuthenticationContext() {
	// This public fixture supplies approved signing pins and a previously
	// captured dual-signed response. No IdP or network connection is needed.
	certificatePEM, err := os.ReadFile("testdata/keycloak-rsa-pss/idp-public-certificate.txt")
	if err != nil {
		panic(err)
	}
	certificate, rest := pem.Decode(certificatePEM)
	if certificate == nil || certificate.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		panic("invalid public certificate fixture")
	}
	wire, err := os.ReadFile("testdata/keycloak-rsa-pss/response.xml")
	if err != nil {
		panic(err)
	}
	profile, err := saml.NewPOSTResponseProfile(saml.POSTResponseConfig{
		SPEntityID:               "https://sp.example.test/saml2/interop/metadata",
		IdentityProviderEntityID: "https://idp.example.test/realms/interop",
		AssertionConsumerURL:     "https://sp.example.test/saml2/interop/acs",
		SigningCertificates:      [][]byte{certificate.Bytes},
	})
	if err != nil {
		panic(err)
	}
	const required = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	selected, err := profile.WithAuthenticationContext(required)
	if err != nil {
		panic(err)
	}
	issued := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	input := saml.POSTResponseInput{
		SAMLResponse: base64.StdEncoding.EncodeToString(bytes.TrimSpace(wire)),
		RequestID:    "_golib_interop_request",
		IssuedAt:     issued,
		ExpiresAt:    issued.Add(5 * time.Minute),
		Now:          issued.Add(time.Minute),
	}
	verified, err := selected.Validate(context.Background(), input)
	if err != nil {
		panic(err)
	}
	classRef, err := verified.AuthenticationContextClassRef()
	if err != nil {
		panic(err)
	}
	fmt.Println(classRef == required)
	// A different exact class is denied, not treated as weaker or stronger.
	different, err := profile.WithAuthenticationContext("urn:example:authentication:other")
	if err != nil {
		panic(err)
	}
	_, err = different.Validate(context.Background(), input)
	fmt.Println(errors.Is(err, saml.ErrInvalidInput))
	// The native owner must still reserve the replay pair and apply current
	// provider, tenant and session policy before issuing any authority.
	// Output:
	// true
	// true
}
