package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock/manual"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

func consumeObservationFixture(t *testing.T) (*BreakGlassConsumeService, BreakGlassConsumeObservationRequest, session.PreAuthTransaction, session.SSORecoveryPreAuthScope, time.Time) {
	t.Helper()
	issued := time.Date(2026, 12, 15, 12, 0, 0, 121, time.UTC)
	cookie, err := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB")
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(7, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	r := BreakGlassConsumeObservationRequest{TenantID: "tenant-a", OrganizationID: "organization-a", PolicyVersion: 3,
		Origin: "https://recovery.example.test", PreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ", Cookie: cookie}
	scope := session.SSORecoveryPreAuthScope{OrganizationID: string(r.OrganizationID), RecipientID: "recipient-a", PolicyVersion: r.PolicyVersion, CapabilityID: "original-capability"}
	binding := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID,
		Purpose: session.PreAuthSSORecovery, Action: session.SSORecoveryPreAuthAction, Origin: r.Origin,
		Nonce: [32]byte{1}, PolicyID: "recovery-policy", PolicyVersion: 11}, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	digest, err := cookie.SSORecoveryPreAuthDigest(key, binding, scope)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewSSORecoveryPreAuthTransaction(session.SSORecoveryPreAuthTransactionSpec{
		Transaction: session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1}, Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	s := &BreakGlassConsumeService{config: BreakGlassConsumeConfig{Origin: r.Origin, PolicyID: "recovery-policy", PolicyVersion: 11,
		BrowserLookupKeys: map[uint32]session.DigestKey{7: key}, Coordinator: kernel.CoordinatorConfig{QueryPolicy: &kernel.CommandQueryPolicy{Clock: manual.NewFixed(issued)}}}}
	return s, r, flow, scope, issued
}

func TestBreakGlassConsumeObservationRejectsUnconfiguredOwner(t *testing.T) {
	for _, owner := range []*BreakGlassConsumeService{nil, {}} {
		out, err := owner.ObserveBreakGlassConsume(context.Background(), BreakGlassConsumeObservationRequest{})
		if !errors.Is(err, sso.ErrInvalidInput) || out != (BreakGlassConsumeObservation{}) {
			t.Fatal("unconfigured owner returned a quota actor", err)
		}
	}
}

func TestBreakGlassConsumeObservationRequiresExactOriginalFlow(t *testing.T) {
	s, originalRequest, flow, originalScope, issued := consumeObservationFixture(t)
	for name, alter := range map[string]func(*BreakGlassConsumeObservationRequest, *session.SSORecoveryPreAuthScope){
		"tenant": func(r *BreakGlassConsumeObservationRequest, _ *session.SSORecoveryPreAuthScope) {
			r.TenantID = "other-tenant"
		},
		"preauth": func(r *BreakGlassConsumeObservationRequest, _ *session.SSORecoveryPreAuthScope) {
			r.PreAuthID = "AgICAgICAgICAgICAgICAg"
		},
		"organization": func(_ *BreakGlassConsumeObservationRequest, scope *session.SSORecoveryPreAuthScope) {
			scope.OrganizationID = "other-organization"
		},
		"recipient": func(_ *BreakGlassConsumeObservationRequest, scope *session.SSORecoveryPreAuthScope) {
			scope.RecipientID = "other-recipient"
		},
		"policy": func(_ *BreakGlassConsumeObservationRequest, scope *session.SSORecoveryPreAuthScope) {
			scope.PolicyVersion++
		},
		"capability": func(_ *BreakGlassConsumeObservationRequest, scope *session.SSORecoveryPreAuthScope) {
			scope.CapabilityID = "other-capability"
		},
		"cookie": func(r *BreakGlassConsumeObservationRequest, _ *session.SSORecoveryPreAuthScope) {
			r.Cookie = session.Token{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, scope := originalRequest, originalScope
			alter(&r, &scope)
			if _, _, err := s.checkBreakGlassConsumeFlow(r, scope, flow, issued); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("substituted original flow admitted", err)
			}
		})
	}
	for name, alter := range map[string]func(*BreakGlassConsumeService){
		"origin":                      func(s *BreakGlassConsumeService) { s.config.Origin = "https://another.example.test" },
		"policy id":                   func(s *BreakGlassConsumeService) { s.config.PolicyID = "other-policy" },
		"policy version":              func(s *BreakGlassConsumeService) { s.config.PolicyVersion++ },
		"missing retained cookie key": func(s *BreakGlassConsumeService) { s.config.BrowserLookupKeys = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *s
			alter(&changed)
			if _, _, err := changed.checkBreakGlassConsumeFlow(originalRequest, originalScope, flow, issued); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("changed browser policy admitted", err)
			}
		})
	}
	for _, now := range []time.Time{issued.Add(-time.Nanosecond), issued.Add(5 * time.Minute)} {
		if _, _, err := s.checkBreakGlassConsumeFlow(originalRequest, originalScope, flow, now); !errors.Is(err, sso.ErrForbidden) {
			t.Fatal("flow admitted outside original interval", err)
		}
	}
	if _, _, err := s.checkBreakGlassConsumeFlow(originalRequest, originalScope, session.PreAuthTransaction{}, issued); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("missing isolated flow admitted", err)
	}
	if _, _, err := s.checkBreakGlassConsumeFlow(originalRequest, originalScope, flow, issued); err != nil {
		t.Fatal("exact live original flow denied", err)
	}
}

func TestBreakGlassConsumeObservationKeepsOriginalRecipientAndEarliestExpiry(t *testing.T) {
	_, r, flow, scope, issued := consumeObservationFixture(t)
	original, err := flow.SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	read := breakGlassConsumeOriginal{original: original, grantIssuedAt: issued, proof: kernel.CapabilityPlan{ExpiresAt: issued.Add(4 * time.Minute)},
		recipient: identity.UserStatusRecord{User: identity.User{TenantID: r.TenantID, ID: scope.RecipientID, Status: identity.StatusActive, Version: 1}, AuthorityVersion: 1}}
	for _, grantExpiry := range []time.Time{issued.Add(4 * time.Minute), issued.Add(6 * time.Minute)} {
		read.proof.ExpiresAt = grantExpiry
		wantExpiry := original.Transaction.Binding.ExpiresAt
		if grantExpiry.Before(wantExpiry) {
			wantExpiry = grantExpiry
		}
		for _, now := range []time.Time{issued, wantExpiry.Add(-time.Nanosecond)} {
			out, err := read.observation(now)
			if err != nil || out.Recipient != scope.RecipientID || !out.ExpiresAt.Equal(wantExpiry) {
				t.Fatal("observation replaced recipient or renewed original cutoff", err)
			}
		}
		for _, now := range []time.Time{issued.Add(-time.Nanosecond), wantExpiry} {
			out, err := read.observation(now)
			if !errors.Is(err, sso.ErrForbidden) || out != (BreakGlassConsumeObservation{}) {
				t.Fatal("out-of-interval observation returned actor", err)
			}
		}
	}
	for name, alter := range map[string]func(*breakGlassConsumeOriginal){
		"inactive recipient":  func(r *breakGlassConsumeOriginal) { r.recipient.User.Status = identity.Status("disabled") },
		"different recipient": func(r *breakGlassConsumeOriginal) { r.recipient.User.ID = "other-recipient" },
		"different tenant":    func(r *breakGlassConsumeOriginal) { r.recipient.User.TenantID = "other-tenant" },
		"future grant":        func(r *breakGlassConsumeOriginal) { r.grantIssuedAt = issued.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := read
			alter(&changed)
			out, err := changed.observation(issued)
			if !errors.Is(err, sso.ErrForbidden) || out != (BreakGlassConsumeObservation{}) {
				t.Fatal("unavailable exact recipient returned quota actor", err)
			}
		})
	}
}

func TestBreakGlassConsumeObservationDiagnosticsAreRedacted(t *testing.T) {
	_, r, _, _, issued := consumeObservationFixture(t)
	for _, value := range []any{r, BreakGlassConsumeObservation{Recipient: "private-recipient", ExpiresAt: issued}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("observation custody serialized", err)
		}
		if text := fmt.Sprintf("%#v", value); strings.Contains(text, "tenant-a") || strings.Contains(text, "private-recipient") || strings.Contains(text, "AQEBAQ") {
			t.Fatal("observation custody disclosed in diagnostics")
		}
		var logs bytes.Buffer
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("observation", "custody", value)
		if text := logs.String(); strings.Contains(text, "tenant-a") || strings.Contains(text, "private-recipient") || strings.Contains(text, "AQEBAQ") || !strings.Contains(text, "redacted") {
			t.Fatal("observation custody disclosed through structured logging")
		}
	}
}
