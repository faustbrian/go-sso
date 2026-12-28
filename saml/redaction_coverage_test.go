package saml

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Every value that can carry protocol secrets, subjects or signed evidence
// renders only its redacted type name and refuses JSON and text encodings.
func TestSensitiveValuesAreRedacted(t *testing.T) {
	for _, value := range []any{
		IDPInitiatedPOSTResponseInput{}, VerifiedIDPInitiatedPOSTResponse{}, LogoutNameID{}, SPProtocolAdapterConfig{},
		LogoutRequest{}, SPProtocolAdapter{}, LogoutRedirect{}, LogoutResponse{}, IDPLogoutError{}, LogoutError{},
		LogoutPOSTResponseFields{}, SignedLogoutPOSTResponse{}, AuthnRequest{}, AuthnRedirect{}, POSTResponseInput{},
		POSTResponseEvidence{}, VerifiedPOSTResponse{}, LogoutPOSTInput{}, VerifiedLogoutPOST{}, LogoutPOSTRequestEvidence{},
		LogoutPOSTResponseEvidence{}, LogoutSubjectEvidence{},
	} {
		name := fmt.Sprintf("%T", value)
		t.Run(name, func(t *testing.T) {
			want := "saml." + strings.TrimPrefix(name, "saml.") + "(redacted)"
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(verb, value); got != want {
					t.Fatal("format", verb, "rendered", got)
				}
			}
			if got := value.(slog.LogValuer).LogValue().String(); got != want {
				t.Fatal("log value rendered", got)
			}
			if data, err := json.Marshal(value); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
				t.Fatal("a JSON encoding was produced", err)
			}
			if data, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
				t.Fatal("a text encoding was produced", err)
			}
		})
	}
}
