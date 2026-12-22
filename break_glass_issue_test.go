package sso_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func breakGlassIssueRequest(t *testing.T) sso.BreakGlassIssueRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("BreakGlass-Retry-Key-Sentinel"))
	if err != nil {
		t.Fatal(err)
	}
	return sso.BreakGlassIssueRequest{TenantID: "tenant-One", OrganizationID: "organization-Two", PolicyVersion: 3,
		Recipient: "recipient-Three", Reason: "IdP outage reason-sentinel", IdempotencyKey: key}
}

func TestBreakGlassIssueRequestAcceptsOnlyBoundedScopedRequests(t *testing.T) {
	if err := breakGlassIssueRequest(t).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, reason := range map[string]string{
		"maximum reason":    strings.Repeat("r", sso.MaxBreakGlassReasonBytes),
		"multibyte reason":  "Störung beim IdP",
		"inner spaces kept": "  outage  ",
	} {
		r := breakGlassIssueRequest(t)
		r.Reason = reason
		if err := r.Validate(); err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
	}
	longest := breakGlassIssueRequest(t)
	longest.TenantID = identity.TenantID(strings.Repeat("t", 128))
	longest.OrganizationID = organization.ID(strings.Repeat("o", 128))
	longest.Recipient = identity.UserID(strings.Repeat("u", 128))
	if err := longest.Validate(); err != nil {
		t.Fatalf("128-byte names refused: %v", err)
	}
	last := breakGlassIssueRequest(t)
	last.PolicyVersion = math.MaxUint64 - 1
	if err := last.Validate(); err != nil {
		t.Fatalf("last revision refused: %v", err)
	}
	for name, mutate := range map[string]func(*sso.BreakGlassIssueRequest){
		"empty tenant":        func(r *sso.BreakGlassIssueRequest) { r.TenantID = "" },
		"spaced organization": func(r *sso.BreakGlassIssueRequest) { r.OrganizationID = "organization Two" },
		"oversized recipient": func(r *sso.BreakGlassIssueRequest) { r.Recipient = identity.UserID(strings.Repeat("u", 129)) },
		"missing recipient":   func(r *sso.BreakGlassIssueRequest) { r.Recipient = "" },
		"zero revision":       func(r *sso.BreakGlassIssueRequest) { r.PolicyVersion = 0 },
		"exhausted revision":  func(r *sso.BreakGlassIssueRequest) { r.PolicyVersion = math.MaxUint64 },
		"missing key":         func(r *sso.BreakGlassIssueRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"empty reason":        func(r *sso.BreakGlassIssueRequest) { r.Reason = "" },
		"blank reason":        func(r *sso.BreakGlassIssueRequest) { r.Reason = " \t " },
		"oversized reason":    func(r *sso.BreakGlassIssueRequest) { r.Reason = strings.Repeat("r", sso.MaxBreakGlassReasonBytes+1) },
		"invalid UTF-8":       func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage \xff" },
		"newline injection":   func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage\nforged audit line" },
		"NUL":                 func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage\x00" },
		"line separator Zl":   func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage\u2028forged audit line" },
		"paragraph sep Zp":    func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage\u2029forged audit line" },
		"bidi override Cf":    func(r *sso.BreakGlassIssueRequest) { r.Reason = "outage \u202edesrever" },
		"zero-width Cf":       func(r *sso.BreakGlassIssueRequest) { r.Reason = "out\u200bage" },
		"non-ASCII tenant":    func(r *sso.BreakGlassIssueRequest) { r.TenantID = "tenänt" },
		"non-ASCII recipient": func(r *sso.BreakGlassIssueRequest) { r.Recipient = "recipiént" },
	} {
		t.Run(name, func(t *testing.T) {
			r := breakGlassIssueRequest(t)
			mutate(&r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestBreakGlassIssueValuesNeverSerialize(t *testing.T) {
	request := breakGlassIssueRequest(t)
	result := sso.BreakGlassIssueResult{AuditID: "audit-sentinel"}
	for _, value := range []any{request, result} {
		text := fmt.Sprintf("%v %+v %#v %s", value, value, value, value)
		for _, secret := range []string{"tenant-One", "organization-Two", "recipient-Three", "reason-sentinel", "Sentinel", "audit-sentinel"} {
			if strings.Contains(text, secret) {
				t.Fatalf("formatted %T leaked %q: %s", value, secret, text)
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatalf("%T JSON = %v", value, err)
		}
		logged, ok := value.(slog.LogValuer)
		if !ok || logged.LogValue().Kind() != slog.KindString || !strings.HasSuffix(logged.LogValue().String(), "(redacted)") {
			t.Fatalf("%T slog value not redacted", value)
		}
	}
	if _, err := request.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("request text serialization allowed")
	}
	if _, err := result.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("result text serialization allowed")
	}
}
