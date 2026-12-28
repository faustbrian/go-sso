package saml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// steppedClock returns at for its first reads reads, then later.
type steppedClock struct {
	mu        sync.Mutex
	at, later time.Time
	reads     int
}

func (c *steppedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reads > 0 {
		c.reads--
		return c.at
	}
	return c.later
}

// cancellingPayload cancels the caller once its first bytes are read.
type cancellingPayload struct {
	*strings.Reader
	cancel context.CancelFunc
}

func (p cancellingPayload) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	p.cancel()
	return n, err
}
func (cancellingPayload) Close() error { return nil }

// A transaction that expires before the capability sets the Start deadline.
func TestSPProtocolAdapterUsesTheEarlierTransactionDeadline(t *testing.T) {
	config, provider, _ := spProtocolAdapterFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config.Signer = key
	config.CapabilityExpiresAt = config.Transaction.ExpiresAt.Add(time.Minute)
	adapter, err := NewSPProtocolAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Start(t.Context(), sso.ProtocolStartCommand{Transaction: config.Transaction, Provider: provider})
	if err != nil || !result.ExpiresAt.Equal(config.Transaction.ExpiresAt) {
		t.Fatal("the start deadline did not follow the earlier transaction expiry", err, result.ExpiresAt)
	}
}

// Start refuses a redirect whose deadline passes after the final admission
// check but before the result is validated.
func TestSPProtocolAdapterStartRefusesALateDeadline(t *testing.T) {
	config, provider, _ := spProtocolAdapterFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config.Signer = key
	// Construction, begin, command validation and the final admission check
	// read the original time; the result validation reads the deadline.
	config.Clock = &steppedClock{at: config.Clock.Now(), later: config.CapabilityExpiresAt, reads: 4}
	adapter, err := NewSPProtocolAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := adapter.Start(t.Context(), sso.ProtocolStartCommand{Transaction: config.Transaction, Provider: provider}); !errors.Is(err, ErrInvalidInput) || result.Redirect.Host != "" {
		t.Fatal("a redirect was disclosed after its deadline", err)
	}
}

// Completion refuses evidence whose admission or validity ends while the
// response is validated, and a caller cancelled while the payload is read.
func TestSPProtocolAdapterCompletionWindows(t *testing.T) {
	config, _, encoded := spProtocolAdapterFixture(t)
	issued := config.Request.IssuedAt
	config.CapabilityExpiresAt = issued.Add(4 * time.Minute)
	for name, later := range map[string]time.Time{
		"admission ends":         config.CapabilityExpiresAt,
		"evidence validity ends": issued.Add(3*time.Minute + time.Second),
	} {
		t.Run(name, func(t *testing.T) {
			c := config
			// Construction, begin and the pre-validation check read the
			// original time; the post-validation check reads later.
			c.Clock = &steppedClock{at: issued.Add(time.Minute), later: later, reads: 3}
			adapter, err := NewSPProtocolAdapter(c)
			if err != nil {
				t.Fatal(err)
			}
			payload := &spAdapterPayload{Reader: strings.NewReader(encoded)}
			verified, err := adapter.CompleteVerified(t.Context(), sso.ProtocolCallback{Transaction: c.Transaction, Payload: payload, MaximumBytes: uint64(len(encoded) + 1)})
			if !errors.Is(err, ErrInvalidInput) || payload.closes != 1 {
				t.Fatal("evidence was returned past its window", err)
			}
			if _, err := verified.Evidence(); err == nil {
				t.Fatal("a refused completion returned evidence")
			}
		})
	}
	adapter, err := NewSPProtocolAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	payload := cancellingPayload{Reader: strings.NewReader(encoded), cancel: cancel}
	if _, err := adapter.CompleteVerified(ctx, sso.ProtocolCallback{Transaction: config.Transaction, Payload: payload, MaximumBytes: uint64(len(encoded) + 1)}); !errors.Is(err, context.Canceled) {
		t.Fatal("a caller cancelled while the payload was read completed", err)
	}
}
