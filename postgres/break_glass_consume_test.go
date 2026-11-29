package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock/manual"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

func TestBreakGlassConsumeRejectsUnconfiguredAuthority(t *testing.T) {
	ctx := context.Background()
	if svc, err := NewBreakGlassConsumeService(nil, BreakGlassConsumeConfig{}); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured service acquired recovery authority")
	}
	var s *BreakGlassConsumeService
	if result, err := s.BeginBreakGlassRecovery(ctx, BreakGlassBeginRequest{}); result.Token != (session.Token{}) || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured service acquired a browser proof")
	}
	result, err := s.BreakGlassConsume(ctx, BreakGlassConsumeRequest{})
	if !errors.Is(err, sso.ErrInvalidInput) || result.AuditID != "" || result.SessionID != "" || !result.ExpiresAt.IsZero() {
		t.Fatal("unconfigured service acquired a recovery result")
	}
	called := false
	err = result.Reveal(ctx, func(context.Context, session.Token, session.CSRFToken) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatal("zero result acquired credential disclosure")
	}
}

func TestBreakGlassConsumeDisclosureIsBoundAndExclusive(t *testing.T) {
	start := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	deadline := start.Add(2*time.Minute + 811*time.Nanosecond)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if until := breakGlassRecoveryExpiry(start, deadline, start.Add(3*time.Minute)); !until.Equal(deadline) {
		t.Fatal("recovery did not preserve the exact shorter browser expiry")
	}
	for _, now := range []time.Time{start.Add(-time.Nanosecond), deadline.Add(-time.Nanosecond), deadline} {
		delivery := &breakGlassRecoveryDelivery{clock: manual.NewFixed(now), maximum: time.Second, issued: start, expires: deadline,
			auditID: "original-recovery-audit", sessionID: id}
		result := BreakGlassConsumeResult{AuditID: delivery.auditID, SessionID: id, ExpiresAt: deadline, delivery: delivery}
		altered := result
		altered.AuditID = "another-audit"
		calls := 0
		use := func(context.Context, session.Token, session.CSRFToken) error { calls++; return sso.ErrUnavailable }
		if err := altered.Reveal(context.Background(), use); !errors.Is(err, sso.ErrInvalidInput) || calls != 0 {
			t.Fatal("substitution acquired disclosure")
		}
		err := result.Reveal(context.Background(), use)
		if !now.Before(start) && now.Before(deadline) {
			if !errors.Is(err, sso.ErrUnavailable) || calls != 1 {
				t.Fatal("original delivery should call exactly once and report delivery failure", err)
			}
			if err := result.Reveal(context.Background(), use); !errors.Is(err, sso.ErrConflict) || calls != 1 {
				t.Fatal("response failure renewed delivery", err)
			}
		} else if !errors.Is(err, sso.ErrForbidden) || calls != 0 {
			t.Fatal("disclosure outside the original interval", err)
		}
	}
}
