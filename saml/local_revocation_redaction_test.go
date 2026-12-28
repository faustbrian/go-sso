package saml

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The session ID is the sensitive leaf of every logout projection, so a
// LocalRevocation must not reach fmt, slog, JSON or text output.
func TestLocalRevocationRedactsEveryRendering(t *testing.T) {
	revocation := LocalRevocation{SessionID: "private-local-session", Version: 4, Committed: true}
	const redacted = "saml.LocalRevocation(redacted)"
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, revocation); got != redacted {
			t.Fatalf("%s rendered %q", format, got)
		}
	}
	for name, handler := range map[string]func(*bytes.Buffer) slog.Handler{
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
	} {
		var out bytes.Buffer
		slog.New(handler(&out)).Info("logout", "revocation", revocation)
		if strings.Contains(out.String(), "private-local-session") || !strings.Contains(out.String(), redacted) {
			t.Fatalf("slog %s handler wrote %s", name, out.String())
		}
	}
	if wire, err := json.Marshal(revocation); wire != nil || !errors.Is(err, ErrSensitiveSerialization) {
		t.Fatalf("JSON = %s, error = %v", wire, err)
	}
	marshaler, ok := any(revocation).(encoding.TextMarshaler)
	if !ok {
		t.Fatal("no refusing MarshalText")
	}
	if text, err := marshaler.MarshalText(); text != nil || !errors.Is(err, ErrSensitiveSerialization) {
		t.Fatalf("text = %s, error = %v", text, err)
	}
}
