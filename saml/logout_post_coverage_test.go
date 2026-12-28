package saml

import (
	"context"
	"errors"
	"testing"
)

// Every signed logout request or response whose shape deviates from the
// profile is refused as invalid input without evidence.
func TestLogoutPOSTRefusesDeviations(t *testing.T) {
	profile, key, now, _ := logoutPOSTSetup(t)
	subject := logoutPOSTSubject()
	nameID := func(attrs, value string) string {
		return `<a:NameID xmlns:a="` + samlAssertionNS + `" Format="` + samlPersistentNameID + `"` + attrs + `>` + value + `</a:NameID>`
	}
	for _, tc := range []struct{ name, root, attrs, body string }{
		{"namespaced request attribute", "LogoutRequest", ` xmlns:x="urn:example:extension"` + logoutPOSTAttrs("LogoutRequest", "") + ` x:extra="1"`, subject},
		{"request expiring before issue", "LogoutRequest", logoutPOSTAttrs("LogoutRequest", ` NotOnOrAfter="2026-11-23T03:59:00Z"`), subject},
		{"namespaced name ID attribute", "LogoutRequest", logoutPOSTAttrs("LogoutRequest", ""), `<a:NameID xmlns:a="` + samlAssertionNS + `" xmlns:x="urn:example:extension" Format="` + samlPersistentNameID + `" x:extra="1">private-subject</a:NameID>`},
		{"unknown name ID attribute", "LogoutRequest", logoutPOSTAttrs("LogoutRequest", ""), nameID(` SPProvidedID="extra"`, "private-subject")},
		{"blank name ID", "LogoutRequest", logoutPOSTAttrs("LogoutRequest", ""), nameID("", "   ")},
		{"status code with an extra attribute", "LogoutResponse", logoutPOSTAttrs("LogoutResponse", ""), `<p:Status><p:StatusCode Extra="1" Value="` + string(LogoutStatusSuccess) + `"></p:StatusCode></p:Status>`},
		{"status code with two nested codes", "LogoutResponse", logoutPOSTAttrs("LogoutResponse", ""), `<p:Status><p:StatusCode Value="` + string(LogoutStatusRequester) + `"><p:StatusCode Value="` + string(LogoutStatusRequestDenied) + `"></p:StatusCode><p:StatusCode Value="` + string(LogoutStatusRequestDenied) + `"></p:StatusCode></p:StatusCode></p:Status>`},
		{"nested code that is not a status code", "LogoutResponse", logoutPOSTAttrs("LogoutResponse", ""), `<p:Status><p:StatusCode Value="` + string(LogoutStatusRequester) + `"><p:StatusMessage>x</p:StatusMessage></p:StatusCode></p:Status>`},
		{"nested code with children", "LogoutResponse", logoutPOSTAttrs("LogoutResponse", ""), `<p:Status><p:StatusCode Value="` + string(LogoutStatusRequester) + `"><p:StatusCode Value="` + string(LogoutStatusRequestDenied) + `"><p:StatusCode Value="` + string(LogoutStatusRequestDenied) + `"></p:StatusCode></p:StatusCode></p:StatusCode></p:Status>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded := logoutPOSTEncoded(logoutPOSTFixture(t, key, tc.root, tc.attrs, tc.body))
			input := LogoutPOSTInput{SAMLRequest: []string{encoded}, Now: now}
			if tc.root == "LogoutResponse" {
				input = LogoutPOSTInput{SAMLResponse: []string{encoded}, Now: now}
			}
			verified, err := profile.Validate(t.Context(), input)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatal("a deviating logout message was not refused as invalid input", err)
			}
			logoutPOSTAssertDenied(t, verified)
		})
	}
}

// A caller cancelled at any of validation's cancellation checks gets its
// cancellation and no evidence; once every check has passed, the request
// validates.
func TestLogoutPOSTCancellationAtEveryCheck(t *testing.T) {
	profile, key, now, _ := logoutPOSTSetup(t)
	input := LogoutPOSTInput{SAMLRequest: []string{logoutPOSTEncoded(logoutPOSTFixture(t, key, "LogoutRequest", logoutPOSTAttrs("LogoutRequest", ""), logoutPOSTSubject()))}, Now: now}
	for n := int32(0); ; n++ {
		if n > 1000 {
			t.Fatal("validation never completed")
		}
		verified, err := profile.Validate(&cancelsAfter{Context: t.Context(), n: n}, input)
		if err == nil {
			if _, err := verified.Request(); err != nil {
				t.Fatal("a completed validation returned no request", err)
			}
			return
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatal("a cancellation at check", n, "was reported as", err)
		}
		logoutPOSTAssertDenied(t, verified)
	}
}
