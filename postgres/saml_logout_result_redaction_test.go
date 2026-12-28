package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// ProviderSAMLLogoutService.Start and ProviderSAMLIDPLogoutService.HandleRequest
// return these results directly. They carry revoked session IDs and the
// command binding, so neither may reach fmt, slog, JSON or text output.
func TestSAMLLogoutResultsRedactEveryRendering(t *testing.T) {
	revocation := saml.LocalRevocation{SessionID: "private-local-session", Version: 4, Committed: true}
	completion := identity.CommandResult{Binding: identity.CommandBinding{UserID: "private-user"}}
	for name, tc := range map[string]struct {
		value    any
		redacted string
	}{
		"Start": {
			ProviderSAMLLogoutStartResult{LocalRevocation: revocation, Completion: completion},
			"sso.postgres.ProviderSAMLLogoutStartResult(redacted)",
		},
		"SettleResponse": {
			ProviderSAMLLogoutResponseResult{LocalRevocation: revocation, Outcome: SAMLLogoutResponseSettled},
			"sso.postgres.ProviderSAMLLogoutResponseResult(redacted)",
		},
		"HandleRequest": {
			ProviderSAMLIDPLogoutResult{LocalRevocations: []saml.LocalRevocation{revocation}, Completion: completion},
			"sso.postgres.ProviderSAMLIDPLogoutResult(redacted)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(format, tc.value); got != tc.redacted {
					t.Fatalf("%s rendered %q", format, got)
				}
			}
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("logout", "result", tc.value)
			if text := out.String(); strings.Contains(text, "private-") || !strings.Contains(text, tc.redacted) {
				t.Fatalf("slog wrote %s", text)
			}
			if wire, err := json.Marshal(tc.value); wire != nil || !errors.Is(err, sso.ErrSensitiveSerialization) {
				t.Fatalf("JSON = %s, error = %v", wire, err)
			}
		})
	}
}
