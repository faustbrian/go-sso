package postgres

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestBreakGlassConsumeValuesLogOnlyARedactedLabel(t *testing.T) {
	const sentinel = "sentinel-break-glass-scope"
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{
		"BreakGlassConsumeConfig":  BreakGlassConsumeConfig{Origin: "https://" + sentinel + ".example", PolicyID: sentinel},
		"BreakGlassConsumeService": BreakGlassConsumeService{},
		"BreakGlassBeginRequest":   BreakGlassBeginRequest{OrganizationID: sentinel, Origin: sentinel},
		"BreakGlassConsumeRequest": BreakGlassConsumeRequest{OrganizationID: sentinel, Origin: sentinel, Cookie: token},
		"BreakGlassConsumeResult": BreakGlassConsumeResult{AuditID: sentinel, SessionID: sentinel,
			delivery: &breakGlassRecoveryDelivery{auditID: sentinel, token: token}},
	}
	for name, value := range values {
		for handler, newHandler := range map[string]func(*bytes.Buffer) slog.Handler{
			"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
			"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		} {
			var out bytes.Buffer
			slog.New(newHandler(&out)).Info("break-glass", "value", value)
			got := out.String()
			if !strings.Contains(got, "sso.postgres."+name+"(redacted)") || strings.Contains(got, sentinel) || strings.Contains(got, "!ERROR") {
				t.Fatalf("%s %s log output was not the redacted label: %s", name, handler, got)
			}
		}
	}
}
