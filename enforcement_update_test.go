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

func enforcementExclusion(t *testing.T, org organization.ID, user identity.UserID) sso.RecoveryExclusion {
	t.Helper()
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	e, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: "tenant-One", OrganizationID: org, UserID: user,
		PolicyVersion: 8, FactorID: factor, EnrollmentVersion: 2, FactorAuthorityVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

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
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	r := sso.EnforcementUpdateRequest{CommandID: command, OrganizationID: "organization-Two", ExpectedVersion: 7,
		VerifiedDomains: []string{"example.com"}, Mode: selected, IdempotencyKey: key}
	if mode == "required" {
		r.RecoveryExclusions = []sso.RecoveryExclusion{enforcementExclusion(t, r.OrganizationID, "admin-Three")}
	}
	return r
}

func TestEnforcementUpdateRequestAcceptsTheV1Shape(t *testing.T) {
	for _, mode := range []string{"required", "disabled"} {
		if err := enforcementUpdateRequest(t, mode).Validate(); err != nil {
			t.Fatalf("%s request refused: %v", mode, err)
		}
	}
	bounds := enforcementUpdateRequest(t, "required")
	bounds.ExpectedVersion = math.MaxUint64 - 2
	bounds.OrganizationID = organization.ID(strings.Repeat("o", 128))
	bounds.VerifiedDomains = nil
	for i := range 128 {
		bounds.VerifiedDomains = append(bounds.VerifiedDomains, fmt.Sprintf("d%d.example.com", i))
	}
	bounds.VerifiedDomains[0] = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".com"
	bounds.RecoveryExclusions = nil
	for i := range 32 {
		bounds.RecoveryExclusions = append(bounds.RecoveryExclusions, enforcementExclusion(t, bounds.OrganizationID, identity.UserID(fmt.Sprintf("admin-%d", i))))
	}
	if len(bounds.VerifiedDomains[0]) != 253 {
		t.Fatalf("fixture domain is %d bytes", len(bounds.VerifiedDomains[0]))
	}
	if err := bounds.Validate(); err != nil {
		t.Fatalf("upper bounds refused: %v", err)
	}
	disabled := enforcementUpdateRequest(t, "disabled")
	disabled.ExpectedVersion = math.MaxUint64 - 1
	if err := disabled.Validate(); err != nil {
		t.Fatalf("last deactivation predecessor refused: %v", err)
	}
}

func TestEnforcementUpdateRequestRefusesOutOfContractInput(t *testing.T) {
	cases := map[string]func(*testing.T, *sso.EnforcementUpdateRequest){
		"zero command":       func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.CommandID = "" },
		"malformed command":  func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.CommandID = "not-a-command" },
		"empty organization": func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.OrganizationID = "" },
		"oversized organization": func(_ *testing.T, r *sso.EnforcementUpdateRequest) {
			r.OrganizationID = organization.ID(strings.Repeat("o", 129))
		},
		"non-ASCII organization": func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.OrganizationID = "organisatiön" },
		"zero version":           func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = 0 },
		"exhausted version":      func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = math.MaxUint64 },
		"no emergency reserve":   func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.ExpectedVersion = math.MaxUint64 - 1 },
		"zero mode":              func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.Mode = sso.EnforcementMode{} },
		"missing key":            func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"no domains":             func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.VerifiedDomains = nil },
		"noncanonical domain":    func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.VerifiedDomains = []string{"Example.COM"} },
		"trailing-dot domain":    func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.VerifiedDomains = []string{"example.com."} },
		"email as domain":        func(_ *testing.T, r *sso.EnforcementUpdateRequest) { r.VerifiedDomains = []string{"user@example.com"} },
		"duplicate domain": func(_ *testing.T, r *sso.EnforcementUpdateRequest) {
			r.VerifiedDomains = []string{"example.com", "example.com"}
		},
		"zero exclusion": func(_ *testing.T, r *sso.EnforcementUpdateRequest) {
			r.RecoveryExclusions = []sso.RecoveryExclusion{{}}
		},
		"duplicate exclusion": func(_ *testing.T, r *sso.EnforcementUpdateRequest) {
			r.RecoveryExclusions = append(r.RecoveryExclusions, r.RecoveryExclusions[0])
		},
		"foreign-org exclusion": func(t *testing.T, r *sso.EnforcementUpdateRequest) {
			r.RecoveryExclusions = []sso.RecoveryExclusion{enforcementExclusion(t, "other-org", "admin")}
		},
		"129 domains": func(_ *testing.T, r *sso.EnforcementUpdateRequest) {
			r.VerifiedDomains = nil
			for i := range 129 {
				r.VerifiedDomains = append(r.VerifiedDomains, fmt.Sprintf("d%d.example.com", i))
			}
		},
		"33 exclusions": func(t *testing.T, r *sso.EnforcementUpdateRequest) {
			r.RecoveryExclusions = nil
			for i := range 33 {
				r.RecoveryExclusions = append(r.RecoveryExclusions, enforcementExclusion(t, r.OrganizationID, identity.UserID(fmt.Sprintf("admin-%d", i))))
			}
		},
		"mixed-tenant exclusions": func(t *testing.T, r *sso.EnforcementUpdateRequest) {
			factor, _ := identity.NewCommandID()
			other, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: "tenant-Other", OrganizationID: r.OrganizationID, UserID: "admin-Four",
				PolicyVersion: 8, FactorID: factor, EnrollmentVersion: 2, FactorAuthorityVersion: 3})
			if err != nil {
				t.Fatal(err)
			}
			r.RecoveryExclusions = append(r.RecoveryExclusions, other)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := enforcementUpdateRequest(t, "required")
			mutate(t, &r)
			if err := r.Validate(); !errors.Is(err, sso.ErrInvalidInput) || !errors.Is(err, sso.InvalidArgumentError{}) {
				t.Fatalf("got %v, want invalid argument", err)
			}
		})
	}
	disabled := enforcementUpdateRequest(t, "disabled")
	disabled.ExpectedVersion = math.MaxUint64
	if err := disabled.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("disabled exhausted version admitted")
	}
	disabled.ExpectedVersion = 0
	if err := disabled.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("disabled zero version admitted")
	}
}

func TestDeclaredEnforcementSetsCompareExactlyIgnoringOrder(t *testing.T) {
	if !sso.SameEnforcementDomains([]string{"a.example", "b.example"}, []string{"b.example", "a.example"}) ||
		sso.SameEnforcementDomains([]string{"a.example"}, []string{"a.example", "b.example"}) ||
		sso.SameEnforcementDomains([]string{"a.example", "a.example"}, []string{"a.example", "b.example"}) {
		t.Fatal("domain set comparison is not exact")
	}
	a, b := enforcementExclusion(t, "org", "admin-A"), enforcementExclusion(t, "org", "admin-B")
	if !sso.SameRecoveryExclusions([]sso.RecoveryExclusion{a, b}, []sso.RecoveryExclusion{b, a}) ||
		!sso.SameRecoveryExclusions(nil, nil) ||
		sso.SameRecoveryExclusions([]sso.RecoveryExclusion{a}, []sso.RecoveryExclusion{b}) ||
		sso.SameRecoveryExclusions([]sso.RecoveryExclusion{a, a}, []sso.RecoveryExclusion{a, b}) ||
		sso.SameRecoveryExclusions([]sso.RecoveryExclusion{{}}, []sso.RecoveryExclusion{{}}) {
		t.Fatal("exclusion set comparison is not exact")
	}
}

func TestEnforcementUpdateValuesNeverSerialize(t *testing.T) {
	request := enforcementUpdateRequest(t, "required")
	result := sso.EnforcementUpdateResult{PolicyVersion: 8, Mode: "required", VerifiedDomains: []string{"example.com"}}
	for _, value := range []any{request, result} {
		text := fmt.Sprintf("%v %+v %#v %s", value, value, value, value)
		for _, secret := range []string{"organization-Two", "example.com", "Sentinel", string(request.CommandID)} {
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
