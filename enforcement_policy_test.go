package sso_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestEnforcementPolicyPreservesExactOrganizationRevision(t *testing.T) {
	mode, err := sso.ParseEnforcementMode("disabled")
	if err != nil || mode.Name() != "disabled" {
		t.Fatalf("explicit disabled mode unavailable: %v", err)
	}
	for _, revision := range []uint64{1, 28, math.MaxUint64} {
		want := sso.EnforcementPolicySpec{TenantID: "tenant-One", OrganizationID: "organization-Two", Version: revision, Mode: mode}
		policy, err := sso.NewEnforcementPolicy(want)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := policy.Spec(); err != nil || got != want {
			t.Fatalf("policy did not preserve exact scope and revision: %v", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", policy), string(want.OrganizationID)) {
			t.Fatal("implicit diagnostics disclose the exact policy owner")
		}
	}
}

func TestEnforcementPolicyRejectsImplicitOrUnsupportedAuthority(t *testing.T) {
	for _, name := range []string{"", "required", "Disabled", "disabled ", "disabled\x00"} {
		if mode, err := sso.ParseEnforcementMode(name); !errors.Is(err, sso.ErrInvalidInput) || mode.Name() != "" {
			t.Fatal("unsupported input produced an enforcement mode")
		}
	}
	valid, err := sso.ParseEnforcementMode("disabled")
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []sso.EnforcementPolicySpec{
		{},
		{TenantID: "tenant", OrganizationID: "organization", Version: 1},
		{TenantID: "tenant", OrganizationID: "organization", Mode: valid},
		{TenantID: "tenant", OrganizationID: "bad organization", Version: 1, Mode: valid},
		{TenantID: "", OrganizationID: "organization", Version: 1, Mode: valid},
	} {
		policy, err := sso.NewEnforcementPolicy(spec)
		if !errors.Is(err, sso.ErrInvalidInput) || policy != (sso.EnforcementPolicy{}) {
			t.Fatal("invalid policy input produced a usable value")
		}
	}
	if spec, err := (sso.EnforcementPolicy{}).Spec(); !errors.Is(err, sso.ErrInvalidInput) || spec != (sso.EnforcementPolicySpec{}) {
		t.Fatal("zero policy selected an authority snapshot")
	}
}
