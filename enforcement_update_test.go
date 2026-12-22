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

func enforcementUpdateRequest(t *testing.T, mode string) sso.EnforcementUpdateRequest {
	t.Helper()
	selected, err := sso.ParseEnforcementMode(mode)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("Enforcement-Retry-Key-Sentinel"))
	if err != nil {
		t.Fatal(err)
	}
	r := sso.EnforcementUpdateRequest{TenantID: "tenant-One", OrganizationID: "organization-Two", ExpectedVersion: 7, Mode: selected, IdempotencyKey: key}
	if mode == "required" {
		r.ProviderID, r.Domain = "provider-Three", "example.com"
	}
	return r
}

func TestEnforcementUpdateRequestAcceptsOnlyClosedTransitions(t *testing.T) {
	for _, mode := range []string{"required", "disabled"} {
		if err := enforcementUpdateRequest(t, mode).Validate(); err != nil {
			t.Fatalf("%s transition refused: %v", mode, err)
		}
	}
	required := enforcementUpdateRequest(t, "required")
	required.ExpectedVersion = math.MaxUint64 - 2
	if err := required.Validate(); err != nil {
		t.Fatalf("last activation predecessor refused: %v", err)
	}
	disabled := enforcementUpdateRequest(t, "disabled")
	disabled.ExpectedVersion = math.MaxUint64 - 1
	if err := disabled.Validate(); err != nil {
		t.Fatalf("last deactivation predecessor refused: %v", err)
	}
	longest := enforcementUpdateRequest(t, "required")
	longest.TenantID = identity.TenantID(strings.Repeat("t", 128))
	longest.OrganizationID = organization.ID(strings.Repeat("o", 128))
	longest.ProviderID = sso.ProviderID(strings.Repeat("p", 128))
	if err := longest.Validate(); err != nil {
		t.Fatalf("128-byte names refused: %v", err)
	}

	cases := map[string]func(*sso.EnforcementUpdateRequest){
		"zero mode":                  func(r *sso.EnforcementUpdateRequest) { r.Mode = sso.EnforcementMode{} },
		"empty tenant":               func(r *sso.EnforcementUpdateRequest) { r.TenantID = "" },
		"spaced organization":        func(r *sso.EnforcementUpdateRequest) { r.OrganizationID = "organization Two" },
		"oversized tenant":           func(r *sso.EnforcementUpdateRequest) { r.TenantID = identity.TenantID(strings.Repeat("t", 129)) },
		"zero version":               func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = 0 },
		"exhausted version":          func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = math.MaxUint64 },
		"activation without reserve": func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = math.MaxUint64 - 1 },
		"missing key":                func(r *sso.EnforcementUpdateRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"non-ASCII tenant":           func(r *sso.EnforcementUpdateRequest) { r.TenantID = "tenänt" },
		"non-ASCII provider":         func(r *sso.EnforcementUpdateRequest) { r.ProviderID = "providér" },
		"missing provider":           func(r *sso.EnforcementUpdateRequest) { r.ProviderID = "" },
		"oversized provider":         func(r *sso.EnforcementUpdateRequest) { r.ProviderID = sso.ProviderID(strings.Repeat("p", 129)) },
		"missing domain":             func(r *sso.EnforcementUpdateRequest) { r.Domain = "" },
		"noncanonical domain":        func(r *sso.EnforcementUpdateRequest) { r.Domain = "Example.COM" },
		"trailing-dot domain":        func(r *sso.EnforcementUpdateRequest) { r.Domain = "example.com." },
		"email suffix as domain":     func(r *sso.EnforcementUpdateRequest) { r.Domain = "user@example.com" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := enforcementUpdateRequest(t, "required")
			mutate(&r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
		})
	}
	for name, mutate := range map[string]func(*sso.EnforcementUpdateRequest){
		"disable with provider": func(r *sso.EnforcementUpdateRequest) { r.ProviderID = "provider-Three" },
		"disable with domain":   func(r *sso.EnforcementUpdateRequest) { r.Domain = "example.com" },
		"disable zero version":  func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = 0 },
		"disable max version":   func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = math.MaxUint64 },
	} {
		t.Run(name, func(t *testing.T) {
			r := enforcementUpdateRequest(t, "disabled")
			mutate(&r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestEnforcementUpdateValuesNeverSerialize(t *testing.T) {
	request := enforcementUpdateRequest(t, "required")
	for _, value := range []any{request, sso.EnforcementUpdateResult{}} {
		text := fmt.Sprintf("%v %+v %#v %s", value, value, value, value)
		for _, secret := range []string{"tenant-One", "organization-Two", "provider-Three", "example.com", "Sentinel"} {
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
	if _, err := (sso.EnforcementUpdateResult{}).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("result text serialization allowed")
	}
}
