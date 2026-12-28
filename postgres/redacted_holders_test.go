package postgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

// These requests and configurations hold a redacted value, such as an
// idempotency key, a login transaction or a session key, beside their own
// fields, so they redact as a whole: fmt, slog, JSON and text output show
// only the type.
func TestRedactedHoldersRedactEveryRendering(t *testing.T) {
	for _, tc := range []struct {
		value    any
		redacted string
	}{
		{OAuth2ProtocolEvidence{}, "sso.postgres.OAuth2ProtocolEvidence(redacted)"},
		{OIDCCallbackEvidence{}, "sso.postgres.OIDCCallbackEvidence(redacted)"},
		{EnforcementActivationRequest{}, "sso.postgres.EnforcementActivationRequest(redacted)"},
		{EnforcementDeactivationRequest{}, "sso.postgres.EnforcementDeactivationRequest(redacted)"},
		{ProviderCredentialsBrowserRequest{}, "sso.postgres.ProviderCredentialsBrowserRequest(redacted)"},
		{ProviderEnableBrowserRequest{}, "sso.postgres.ProviderEnableBrowserRequest(redacted)"},
		{ProviderLogoutStartRequest{}, "sso.postgres.ProviderLogoutStartRequest(redacted)"},
		{ProviderRegistrationBrowserRequest{}, "sso.postgres.ProviderRegistrationBrowserRequest(redacted)"},
		{ProviderUpdateBrowserRequest{}, "sso.postgres.ProviderUpdateBrowserRequest(redacted)"},
		{SAMLSigninStartRequest{}, "sso.postgres.SAMLSigninStartRequest(redacted)"},
		{ProviderLoginCompletionConfig{}, "sso.postgres.ProviderLoginCompletionConfig(redacted)"},
		{ProviderSAMLLoginCompletionConfig{}, "sso.postgres.ProviderSAMLLoginCompletionConfig(redacted)"},
		{ProviderGrantRefreshConfig{}, "sso.postgres.ProviderGrantRefreshConfig(redacted)"},
		{ProviderGrantRevocationConfig{}, "sso.postgres.ProviderGrantRevocationConfig(redacted)"},
		{OrganizationDeletionDirectoryCloseConfig{}, "sso.postgres.OrganizationDeletionDirectoryCloseConfig(redacted)"},
		{OrganizationDeletionSCIMAcknowledgementConfig{}, "sso.postgres.OrganizationDeletionSCIMAcknowledgementConfig(redacted)"},
		{ProviderSAMLIDPLogoutConfig{}, "sso.postgres.ProviderSAMLIDPLogoutConfig(redacted)"},
		{SSOAnonymizationConfig{}, "sso.postgres.SSOAnonymizationConfig(redacted)"},
		{SSOOrganizationDeletionConfig{}, "sso.postgres.SSOOrganizationDeletionConfig(redacted)"},
		{ProviderDeletionSessionNonIssuanceQuery{}, "sso.postgres.ProviderDeletionSessionNonIssuanceQuery(redacted)"},
		{ProviderDeletionSessionSettlementQuery{}, "sso.postgres.ProviderDeletionSessionSettlementQuery(redacted)"},
	} {
		t.Run(tc.redacted, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(format, tc.value); got != tc.redacted {
					t.Fatalf("%s rendered %q", format, got)
				}
			}
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("value", "value", tc.value)
			if !strings.Contains(out.String(), `"value":"`+tc.redacted+`"`) {
				t.Fatalf("slog wrote %s", out.String())
			}
			if wire, err := json.Marshal(tc.value); wire != nil || !errors.Is(err, sso.ErrSensitiveSerialization) {
				t.Fatalf("JSON = %s, error = %v", wire, err)
			}
			marshaler, ok := tc.value.(encoding.TextMarshaler)
			if !ok {
				t.Fatal("no refusing MarshalText")
			}
			if text, err := marshaler.MarshalText(); text != nil || !errors.Is(err, sso.ErrSensitiveSerialization) {
				t.Fatalf("text = %s, error = %v", text, err)
			}
		})
	}
}
