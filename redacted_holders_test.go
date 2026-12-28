package sso_test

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
		{sso.NativeDomainVerificationRequest{}, "sso.NativeDomainVerificationRequest(redacted)"},
		{sso.ProtocolStartCommand{}, "sso.ProtocolStartCommand(redacted)"},
		{sso.ProviderRegisterOidcRequest{}, "sso.ProviderRegisterOidcRequest(redacted)"},
		{sso.ProviderUpdateRequest{}, "sso.ProviderUpdateRequest(redacted)"},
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
