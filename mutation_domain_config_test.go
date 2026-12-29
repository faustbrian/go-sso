package sso_test

import (
	"errors"
	"testing"
	"time"

	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-sso"
)

// A domain configuration accepts its duration and TTL bounds exactly and
// requires a named, fail-closed, non-concurrency rate policy.
func TestDomainConfigBounds(t *testing.T) {
	build := func(t *testing.T, change func(*sso.DomainConfig)) error {
		f := newDomainFlow(t, false)
		cfg := f.config
		change(&cfg)
		_, err := sso.NewService(cfg, f.claims, f.factory, f.store, f.auth, "127.0.0.1")
		return err
	}
	for name, change := range map[string]func(*sso.DomainConfig){
		"a minute's observation":     func(c *sso.DomainConfig) { c.MaximumDuration = time.Minute },
		"a fifteen-minute challenge": func(c *sso.DomainConfig) { c.ChallengeTTL = 15 * time.Minute },
		"a day's challenge":          func(c *sso.DomainConfig) { c.ChallengeTTL = 24 * time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			if err := build(t, change); err != nil {
				t.Fatal("a configuration at its bound was refused", err)
			}
		})
	}
	policy := func(t *testing.T, spec ratelimit.PolicySpec) ratelimit.Policy {
		p, err := ratelimit.NewPolicy(spec)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, change := range map[string]func(*testing.T, *sso.DomainConfig){
		"no rate policy": func(_ *testing.T, c *sso.DomainConfig) { c.RatePolicy = ratelimit.Policy{} },
		"a fail-open rate policy": func(t *testing.T, c *sso.DomainConfig) {
			c.RatePolicy = policy(t, ratelimit.PolicySpec{ID: "sso-domain", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 100, Period: time.Hour, FailureMode: ratelimit.FailOpen})
		},
		"a concurrency rate policy": func(t *testing.T, c *sso.DomainConfig) {
			c.RatePolicy = policy(t, ratelimit.PolicySpec{ID: "sso-domain", Revision: "1", Algorithm: ratelimit.Concurrency, Capacity: 1, Lease: time.Second})
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := build(t, func(c *sso.DomainConfig) { change(t, c) }); !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("an unusable rate policy was accepted", err)
			}
		})
	}
}
