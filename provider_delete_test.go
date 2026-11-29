package sso_test

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestProviderDeleteRequestRequiresOneExactProviderVersion(t *testing.T) {
	for _, request := range []sso.ProviderDeleteRequest{
		{ProviderID: "provider:2026/oidc", ExpectedVersion: 1},
		{ProviderID: strings.Repeat("x", 128), ExpectedVersion: math.MaxUint64},
	} {
		if err := request.Validate(); err != nil {
			t.Fatalf("valid deletion intent rejected: %v", err)
		}
	}
	for name, request := range map[string]sso.ProviderDeleteRequest{
		"empty provider":   {ExpectedVersion: 1},
		"missing revision": {ProviderID: "provider"},
		"overlong provider": {ProviderID: strings.Repeat("x", 129),
			ExpectedVersion: 1},
		"leading space": {ProviderID: " provider", ExpectedVersion: 1},
		"control byte":  {ProviderID: "provider\n", ExpectedVersion: 1},
		"non-ascii":     {ProviderID: "prøvider", ExpectedVersion: 1},
	} {
		t.Run(name, func(t *testing.T) {
			if err := request.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatalf("invalid deletion intent not rejected: %v", err)
			}
		})
	}
}

func TestProviderDeleteResultKeepsPendingSeparateFromDeleted(t *testing.T) {
	const id organization.CascadeID = "AgICAgICAgICAgICAgICAg"
	for _, status := range []organization.LifecycleCascadeStatus{
		organization.CascadeDeletionPending, organization.CascadeUnknown, organization.CascadeDeleted,
	} {
		cascade := organization.LifecycleCascadeResult{CascadeID: id, Generation: 1, Status: status}
		result := sso.ProviderDeleteResult{Cascade: cascade}
		if result.Cascade.Validate() != nil || result.Cascade.CascadeID != id || result.Cascade.Generation != 1 || result.Cascade.Status != status {
			t.Fatal("deletion result changed the owning cascade projection")
		}
	}
}
