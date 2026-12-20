package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

const cacheIssuer = "https://idp.example.test/tenant"

var cacheSource = url.URL{Scheme: "https", Host: "idp.example.test", Path: "/.well-known/openid-configuration"}

type cacheResolver func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error)

func (resolve cacheResolver) ResolveOIDCRegistrationMetadata(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
	return resolve(ctx, issuer, source)
}

func cacheMetadata(t *testing.T, revision string) sso.OIDCStaticMetadata {
	t.Helper()
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{
		Issuer: cacheIssuer, AuthorizationEndpoint: "https://idp.example.test/authorize?revision=" + revision,
		TokenEndpoint: "https://idp.example.test/token", JWKSURI: "https://idp.example.test/jwks",
	})
	if err != nil {
		t.Fatal(err)
	}
	return metadata
}

func TestRegistrationMetadataCacheRefreshesAtOriginalBoundAndNeverFallsBack(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	first, second := cacheMetadata(t, "one"), cacheMetadata(t, "two")
	calls := 0
	fail := false
	cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource, TTL: 5 * time.Minute, Clock: func() time.Time { return now },
		Resolver: cacheResolver(func(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
			calls++
			if issuer != cacheIssuer || source.String() != cacheSource.String() {
				t.Fatal("resolution changed the approved pair")
			}
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
				t.Fatal("cache miss did not retain the bounded resolution deadline")
			}
			if fail {
				return sso.OIDCStaticMetadata{}, errors.New("private resolver failure")
			}
			if calls == 1 {
				return first, nil
			}
			return second, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(want sso.OIDCStaticMetadata, wantCalls int) {
		t.Helper()
		got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
		if err != nil || got != want || calls != wantCalls {
			t.Fatal("cache changed the selected snapshot or refresh boundary", calls, err)
		}
	}
	read(first, 1)
	now = now.Add(5*time.Minute - time.Nanosecond)
	read(first, 1)
	now = now.Add(time.Nanosecond)
	fail = true
	got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
	if !errors.Is(err, sso.ErrUnavailable) || got != (sso.OIDCStaticMetadata{}) || calls != 2 || strings.Contains(err.Error(), "private") {
		t.Fatal("expired metadata was reused or resolver diagnostics escaped", calls, err)
	}
	fail = false
	read(second, 3)
	read(second, 3)
}

func TestRegistrationMetadataCacheDefaultAndClosedSelection(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	metadata := cacheMetadata(t, "one")
	calls := 0
	cfg := oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource, Clock: func() time.Time { return now },
		Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) { calls++; return metadata, nil }),
	}
	cache, err := oidc.NewRegistrationMetadataCache(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		issuer string
		source url.URL
	}{
		{cacheIssuer + "/", cacheSource},
		{cacheIssuer, url.URL{Scheme: "https", Host: "other.example.test", Path: cacheSource.Path}},
	} {
		if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), candidate.issuer, candidate.source); !errors.Is(err, sso.ErrForbidden) || got != (sso.OIDCStaticMetadata{}) || calls != 0 {
			t.Fatal("foreign configuration reached the trusted resolver or cache", err)
		}
	}
	for _, advance := range []time.Duration{0, time.Hour - time.Nanosecond, time.Nanosecond} {
		now = now.Add(advance)
		if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || got != metadata {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatal("zero TTL did not select the catalog's one-hour default", calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := cache.ResolveOIDCRegistrationMetadata(ctx, cacheIssuer, cacheSource); !errors.Is(err, context.Canceled) || calls != 2 {
		t.Fatal("canceled caller received cached data or reached resolution", err)
	}
	for _, ttl := range []time.Duration{-time.Second, time.Minute, 24*time.Hour + time.Nanosecond} {
		invalid := cfg
		invalid.TTL = ttl
		if cache, err := oidc.NewRegistrationMetadataCache(invalid); !errors.Is(err, sso.ErrInvalidInput) || cache != nil {
			t.Fatal("cache admitted a TTL outside the catalog bounds")
		}
	}
	var typedNil cacheResolver
	cfg.Resolver = typedNil
	if cache, err := oidc.NewRegistrationMetadataCache(cfg); !errors.Is(err, sso.ErrInvalidInput) || cache != nil {
		t.Fatal("cache admitted an absent trusted resolver")
	}
}

func TestRegistrationMetadataCacheSharesOneResolutionAndFailure(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[failed], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				metadata := cacheMetadata(t, "one")
				var calls atomic.Int32
				release := make(chan struct{})
				cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
					Issuer: cacheIssuer, DiscoveryURL: cacheSource,
					Resolver: cacheResolver(func(ctx context.Context, _ string, _ url.URL) (sso.OIDCStaticMetadata, error) {
						calls.Add(1)
						select {
						case <-release:
						case <-ctx.Done():
							return sso.OIDCStaticMetadata{}, ctx.Err()
						}
						if failed {
							return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
						}
						return metadata, nil
					}),
				})
				if err != nil {
					t.Fatal(err)
				}
				type result struct {
					metadata sso.OIDCStaticMetadata
					err      error
				}
				results := make(chan result, 8)
				alias := *cache
				for caller := range 8 {
					go func() {
						selected := cache
						if caller%2 != 0 {
							selected = &alias
						}
						got, err := selected.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
						results <- result{got, err}
					}()
				}
				synctest.Wait()
				close(release)
				for range 8 {
					got := <-results
					if failed && (!errors.Is(got.err, sso.ErrUnavailable) || got.metadata != (sso.OIDCStaticMetadata{})) ||
						!failed && (got.err != nil || got.metadata != metadata) {
						t.Fatal("shared resolution changed its result", got.err)
					}
				}
				if calls.Load() != 1 {
					t.Fatal("concurrent callers repeated a shared resolution", calls.Load())
				}
			})
		})
	}
}

func TestRegistrationMetadataCacheLeaderCancellationDoesNotCancelWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
			Issuer: cacheIssuer, DiscoveryURL: cacheSource,
			Resolver: cacheResolver(func(ctx context.Context, _ string, _ url.URL) (sso.OIDCStaticMetadata, error) {
				<-ctx.Done()
				return sso.OIDCStaticMetadata{}, ctx.Err()
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		leader, cancel := context.WithCancel(t.Context())
		defer cancel()
		leaderResult, waiterResult := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(leader, cacheIssuer, cacheSource)
			leaderResult <- err
		}()
		synctest.Wait()
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			waiterResult <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-leaderResult; !errors.Is(err, context.Canceled) {
			t.Fatal("original canceled leader lost its own context result", err)
		}
		if err := <-waiterResult; !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("independent waiter inherited another caller's cancellation", err)
		}
	})
}

func TestRegistrationMetadataCacheRejectsInvalidRefreshesAndDiagnostics(t *testing.T) {
	for _, failure := range []string{"zero metadata", "foreign issuer", "panic", "expired resolution", "backward clock"} {
		t.Run(failure, func(t *testing.T) {
			now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			metadata := cacheMetadata(t, "one")
			calls := 0
			fail := false
			config := oidc.RegistrationMetadataCacheConfig{
				Issuer: cacheIssuer, DiscoveryURL: cacheSource, TTL: 5 * time.Minute, Clock: func() time.Time { return now },
				Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
					calls++
					if fail {
						switch failure {
						case "zero metadata":
							return sso.OIDCStaticMetadata{}, nil
						case "foreign issuer":
							spec, _ := metadata.Spec()
							spec.Issuer += "/foreign"
							return sso.NewOIDCStaticMetadata(spec)
						case "panic":
							panic("private resolver panic")
						case "expired resolution":
							now = now.Add(5 * time.Minute)
						case "backward clock":
							now = now.Add(-time.Second)
						}
					}
					return metadata, nil
				}),
			}
			cache, err := oidc.NewRegistrationMetadataCache(config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil {
				t.Fatal(err)
			}
			now = now.Add(5 * time.Minute)
			fail = true
			got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			if !errors.Is(err, sso.ErrUnavailable) || got != (sso.OIDCStaticMetadata{}) || calls != 2 || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid refresh returned metadata or diagnostics", err)
			}
			fail = false
			if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || got != metadata || calls != 3 {
				t.Fatal("failed refresh retained a result or stranded subsequent resolution", err)
			}
			for _, value := range []any{config, cache, *cache} {
				if strings.Contains(fmt.Sprintf("%#v", value), "example.test") {
					t.Fatal("implicit formatting exposed discovery configuration")
				}
				if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
					t.Fatal("implicit serialization exposed resolver configuration", err)
				}
			}
		})
	}
}

func TestRegistrationMetadataCacheDoesNotReturnAHitAfterClockCancelsCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	metadata := cacheMetadata(t, "one")
	cancelOnClock := false
	cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource,
		Clock: func() time.Time {
			if cancelOnClock {
				cancel()
			}
			return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		},
		Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) { return metadata, nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.ResolveOIDCRegistrationMetadata(ctx, cacheIssuer, cacheSource); err != nil {
		t.Fatal(err)
	}
	cancelOnClock = true
	got, err := cache.ResolveOIDCRegistrationMetadata(ctx, cacheIssuer, cacheSource)
	if !errors.Is(err, context.Canceled) || got != (sso.OIDCStaticMetadata{}) {
		t.Fatal("canceled caller received cached configuration", err)
	}
}

func TestRegistrationMetadataCacheOlderSampleReusesNewerSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		metadata := cacheMetadata(t, "one")
		older := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		newer := older.Add(time.Second)
		sampled, release := make(chan struct{}), make(chan struct{})
		var releaseOnce sync.Once
		releaseSample := func() { releaseOnce.Do(func() { close(release) }) }
		defer releaseSample()
		var clockCalls, resolutions atomic.Int32
		cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
			Issuer: cacheIssuer, DiscoveryURL: cacheSource,
			Clock: func() time.Time {
				if clockCalls.Add(1) == 1 {
					// This caller already sampled the earlier time, but has
					// not acquired the cache lock when the newer call publishes.
					close(sampled)
					<-release
					return older
				}
				return newer
			},
			Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
				resolutions.Add(1)
				return metadata, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			metadata sso.OIDCStaticMetadata
			err      error
		}
		delayed := make(chan result, 1)
		go func() {
			got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			delayed <- result{got, err}
		}()
		<-sampled
		if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || got != metadata {
			t.Fatal("newer caller did not publish its valid snapshot", err)
		}
		releaseSample()
		if got := <-delayed; got.err != nil || got.metadata != metadata {
			t.Fatal("older pre-lock observation invalidated a newer valid snapshot", got.err)
		}
		if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || got != metadata || resolutions.Load() != 1 {
			t.Fatal("delayed caller failed to preserve the single reusable resolution", resolutions.Load(), err)
		}
	})
}

func TestRegistrationMetadataCacheStillDeniesRealClockRegression(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	metadata := cacheMetadata(t, "one")
	resolutions := 0
	cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource, Clock: func() time.Time { return now },
		Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
			resolutions++
			return metadata, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Second)
	if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); !errors.Is(err, sso.ErrUnavailable) || got != (sso.OIDCStaticMetadata{}) || resolutions != 1 {
		t.Fatal("confirmed clock regression returned a snapshot or resolved again", err)
	}
	now = now.Add(time.Second)
	if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || got != metadata || resolutions != 2 {
		t.Fatal("confirmed clock regression retained the invalidated snapshot", err)
	}
}
