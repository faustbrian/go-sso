package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestProviderLoginFlowInstantBoundsTheFlowStamp(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name   string
		issued time.Time
		now    time.Time
		want   time.Time
		err    error
	}{
		{name: "issued 100ms ahead", issued: now.Add(100 * time.Millisecond), now: now, want: now.Add(100 * time.Millisecond)},
		{name: "issued exactly the stamp lead ahead", issued: now.Add(identity.MaximumStampLead), now: now, want: now.Add(identity.MaximumStampLead)},
		{name: "issued past the stamp lead", issued: now.Add(identity.MaximumStampLead + time.Nanosecond), now: now, err: identity.ErrStampAhead},
		{name: "issued behind", issued: now.Add(-time.Minute), now: now, want: now},
		{name: "zero now", issued: now, now: time.Time{}, err: identity.ErrInvalidDeadlineTime},
		{name: "zero issue stamp", issued: time.Time{}, now: now, err: identity.ErrInvalidDeadlineTime},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := providerLoginFlowInstant(c.now, session.PreAuthBinding{IssuedAt: c.issued, ExpiresAt: now.Add(time.Hour)})
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("got %v %v, want %v", got, err, c.err)
				}
				return
			}
			if err != nil || !got.Equal(c.want) {
				t.Fatalf("got %v %v, want %v", got, err, c.want)
			}
		})
	}
}
