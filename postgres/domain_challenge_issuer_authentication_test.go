package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func domainIssuerHistoricalFixture(t *testing.T) (*domainChallengeIssuer, identity.CommandBinding, kernel.SSODomainChallengeIssuanceSelection, []byte) {
	t.Helper()
	store, command, wire, _ := domainIssuerPreparationFixture(t)
	spec, _ := command.Feature()
	var prepared domainChallengeGenerationPrepared
	if err := json.Unmarshal(wire, &prepared); err != nil {
		t.Fatal(err)
	}
	selected := kernel.SSODomainChallengeIssuanceSelection{TenantID: spec.Binding.TenantID, IssuerID: spec.Binding.UserID,
		CommandID: spec.Binding.CommandID, Intent: prepared.Intent, Fingerprint: [32]byte{1}, PreparationGeneration: 3,
		Digest: prepared.Digest, IssuedAt: prepared.IssuedAt, ExpiresAt: prepared.ExpiresAt}
	return &domainChallengeIssuer{store: store}, spec.Binding, selected, wire
}

func TestDomainIssuerHistoricalAuthenticationChecksActualRetainedCiphertext(t *testing.T) {
	owner, binding, selected, wire := domainIssuerHistoricalFixture(t)
	original := bytes.Clone(wire)
	if err := owner.AuthenticateSSODomainChallengeIssuance(t.Context(), binding, selected, wire); err != nil {
		t.Fatal("authenticate original native preparation", err)
	}
	if !bytes.Equal(wire, original) {
		t.Fatal("historical authentication changed borrowed ciphertext")
	}
	if strings.Contains(fmt.Sprintf("%#v", owner), "test-only-original-capability") {
		t.Fatal("owner exposed plaintext")
	}
}

func TestDomainIssuerHistoricalAuthenticationRejectsSelectedScopeDrift(t *testing.T) {
	owner, binding, selected, wire := domainIssuerHistoricalFixture(t)
	for name, change := range map[string]func(*kernel.SSODomainChallengeIssuanceSelection){
		"tenant":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.TenantID = "another" },
		"issuer":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.IssuerID = "another" },
		"command":                               func(s *kernel.SSODomainChallengeIssuanceSelection) { s.CommandID = "AAAAAAAAAAAAAAAAAAAAAg" },
		"organization":                          func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.OrganizationID = "another" },
		"claim":                                 func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.ClaimID = "another" },
		"domain":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.Domain = "another.example" },
		"ownership version":                     func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.OwnershipVersion++ },
		"claim version":                         func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.ClaimVersion++ },
		"method":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.Method = "dns" },
		"SSO generation":                        func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.Generation++ },
		"digest":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Digest[0] ^= 1 },
		"issued":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.IssuedAt = s.IssuedAt.Add(time.Microsecond) },
		"expiry":                                func(s *kernel.SSODomainChallengeIssuanceSelection) { s.ExpiresAt = s.ExpiresAt.Add(time.Second) },
		"missing Kernel preparation generation": func(s *kernel.SSODomainChallengeIssuanceSelection) { s.PreparationGeneration = 0 },
		"missing Kernel fingerprint":            func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Fingerprint = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := selected
			change(&changed)
			if err := owner.AuthenticateSSODomainChallengeIssuance(t.Context(), binding, changed, wire); err == nil {
				t.Fatal("drifted selection authenticated")
			}
		})
	}
}

func TestDomainIssuerHistoricalAuthenticationRejectsWrongBindingAndCiphertext(t *testing.T) {
	owner, binding, selected, wire := domainIssuerHistoricalFixture(t)
	for name, change := range map[string]func(*identity.CommandBinding){
		"policy":      func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"correlation": func(b *identity.CommandBinding) { b.CorrelationID = "another" },
		"schema":      func(b *identity.CommandBinding) { b.SchemaVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			change(&changed)
			if err := owner.AuthenticateSSODomainChallengeIssuance(t.Context(), changed, selected, wire); err == nil {
				t.Fatal("changed authoritative binding authenticated")
			}
		})
	}
	var frame domainChallengeGenerationPrepared
	if err := json.Unmarshal(wire, &frame); err != nil {
		t.Fatal(err)
	}
	frame.Ciphertext[len(frame.Ciphertext)/2] ^= 1
	corrupt, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{nil, []byte("metadata-only"), corrupt, append(bytes.Clone(wire), ' '), make([]byte, (96<<10)+1)} {
		if err := owner.AuthenticateSSODomainChallengeIssuance(t.Context(), binding, selected, input); err == nil {
			t.Fatal("unauthenticated preparation accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.AuthenticateSSODomainChallengeIssuance(ctx, binding, selected, wire); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not conserved", err)
	}
}

func TestDomainIssuerHistoricalAuthenticationRejectsAuthenticatedWrongDigest(t *testing.T) {
	store, command, _, now := domainIssuerPreparationFixture(t)
	spec, _ := command.Feature()
	intent, _ := kernel.SSODomainChallengeCommandIntent(command)
	digest := [32]byte{0x71}
	wire, err := store.prepare(t.Context(), command, digest, now, now.Add(time.Hour), []byte("test-only-original-capability"))
	if err != nil {
		t.Fatal(err)
	}
	selected := kernel.SSODomainChallengeIssuanceSelection{TenantID: spec.Binding.TenantID, IssuerID: spec.Binding.UserID,
		CommandID: spec.Binding.CommandID, Intent: intent, Fingerprint: [32]byte{1}, PreparationGeneration: 3,
		Digest: digest, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	owner := &domainChallengeIssuer{store: store}
	if err := owner.AuthenticateSSODomainChallengeIssuance(t.Context(), spec.Binding, selected, wire); err == nil {
		t.Fatal("authenticated frame hid a plaintext digest mismatch")
	}
}
