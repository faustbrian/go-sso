package oidc_test

import (
	"context"
	"encoding"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

func assertRedacted(t *testing.T, values ...any) {
	t.Helper()
	for _, value := range values {
		if logger, ok := value.(slog.LogValuer); ok && !strings.HasSuffix(logger.LogValue().String(), "(redacted)") {
			t.Fatal("a log value was not redacted", logger.LogValue().String())
		}
		if data, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a text encoding was produced", err)
		}
	}
}

// RP logout refuses a zero profile, malformed or invisible callback fields
// and a cancelled redirect, and keeps every provider category's fixed text.
func TestRPLogoutRefusalsAndFixedDiagnostics(t *testing.T) {
	if _, err := (oidc.RPLogoutProfile{}).Spec(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero profile returned facts", err)
	}
	state := oidc.NewRPLogoutState([32]byte{1})
	for name, query := range map[string]string{
		"field without value": "state",
		"bad escape":          "state=%zz",
		"invisible error":     "state=" + state.Encode() + "&error=a%20b",
	} {
		if _, err := oidc.ParseRPLogoutCallback(query); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal(name, "was parsed", err)
		}
	}
	profile, err := oidc.NewRPLogoutProfile(logoutWireProfile())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if redirect, err := profile.Redirect(ctx, state); !errors.Is(err, context.Canceled) || redirect.String() != "" {
		t.Fatal("a cancelled redirect was rendered", err)
	}
	for code, want := range map[string]string{
		"access_denied":           "sso oidc: provider declined logout",
		"invalid_request":         "sso oidc: provider rejected logout request",
		"temporarily_unavailable": "sso oidc: provider logout unavailable",
		"vendor_specific":         "sso oidc: provider logout error",
	} {
		callback, err := oidc.ParseRPLogoutCallback(url.Values{"state": {state.Encode()}, "error": {code}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if err := callback.ProviderErrorFor(t.Context(), profile, state, logoutWireProfile().CallbackURI); err == nil || err.Error() != want {
			t.Fatal("a provider category lost its fixed text", code, err)
		}
	}
	var missing *oidc.RPLogoutProviderError
	if missing.Kind() != oidc.RPLogoutProviderUnknown {
		t.Fatal("a nil provider error had a category")
	}
	callback, err := oidc.ParseRPLogoutCallback("state=" + state.Encode())
	if err != nil {
		t.Fatal(err)
	}
	assertRedacted(t, state, callback, oidc.RPLogoutProviderError{})
}

// structResolver is a resolver held by value.
type structResolver struct{ metadata sso.OIDCStaticMetadata }

func (r structResolver) ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
	return r.metadata, nil
}

// The cache refuses an invalid pairing, a nil receiver and a zero clock, and
// accepts a resolver held by value.
func TestRegistrationMetadataCacheConstructionAndZeroClock(t *testing.T) {
	resolver := structResolver{metadata: cacheMetadata(t, "one")}
	if _, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{Issuer: cacheIssuer, DiscoveryURL: url.URL{Scheme: "http", Host: "idp.example.test"}, Resolver: resolver}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an insecure discovery source was cached", err)
	}
	var missing *oidc.RegistrationMetadataCache
	if _, err := missing.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil cache resolved", err)
	}
	cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{Issuer: cacheIssuer, DiscoveryURL: cacheSource, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	if metadata, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil || metadata != resolver.metadata {
		t.Fatal("a resolver held by value did not resolve", err)
	}
	zero, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{Issuer: cacheIssuer, DiscoveryURL: cacheSource, Resolver: resolver, Clock: func() time.Time { return time.Time{} }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zero.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a zero clock resolved", err)
	}
	assertRedacted(t, oidc.RegistrationMetadataCacheConfig{}, oidc.RegistrationMetadataCache{})
}

// When the clock sampled before a cached snapshot is confirmed by a second
// read, that read can still fail: a zero time is unavailable and a caller
// cancelled during it gets its cancellation.
func TestRegistrationMetadataCacheRegressionRecheckFailures(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for name, recheck := range map[string]func(context.CancelFunc) time.Time{
		"zero time":           func(context.CancelFunc) time.Time { return time.Time{} },
		"cancelled during it": func(cancel context.CancelFunc) time.Time { cancel(); return start.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reads atomic.Int32
			clock := func() time.Time {
				switch reads.Add(1) {
				case 1, 2:
					return start
				case 3:
					return start.Add(-time.Second)
				default:
					return recheck(cancel)
				}
			}
			cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{Issuer: cacheIssuer, DiscoveryURL: cacheSource, Resolver: structResolver{metadata: cacheMetadata(t, "one")}, Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); err != nil {
				t.Fatal(err)
			}
			_, err = cache.ResolveOIDCRegistrationMetadata(ctx, cacheIssuer, cacheSource)
			if name == "zero time" && !errors.Is(err, sso.ErrUnavailable) || name != "zero time" && !errors.Is(err, context.Canceled) {
				t.Fatal("the recheck failure was not reported", err)
			}
		})
	}
}

// A waiter whose own context ends during the shared resolution leaves with
// its context error, and a waiter that wakes after the shared result expired
// gets no stale metadata.
func TestRegistrationMetadataCacheWaiterOutcomes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		release := make(chan struct{})
		var reads atomic.Int32
		clock := func() time.Time {
			switch reads.Add(1) {
			case 1, 2, 3:
				return start
			case 4:
				return start.Add(time.Second)
			default:
				return start.Add(2 * time.Hour)
			}
		}
		cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
			Issuer: cacheIssuer, DiscoveryURL: cacheSource, Clock: clock,
			Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
				<-release
				return cacheMetadata(t, "one"), nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		leader, late, leaving := make(chan error, 1), make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			leader <- err
		}()
		synctest.Wait()
		waiter, cancel := context.WithCancel(t.Context())
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(waiter, cacheIssuer, cacheSource)
			leaving <- err
		}()
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			late <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-leaving; !errors.Is(err, context.Canceled) {
			t.Fatal("a waiter outlived its own context", err)
		}
		close(release)
		if err := <-leader; err != nil {
			t.Fatal("the shared resolution failed", err)
		}
		if err := <-late; !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("a waiter received an expired shared result", err)
		}
	})
}

// A UserInfo endpoint that cannot be reached leaves the exchange unsettled
// and never reaches the token sink.
func TestUserInfoUnreachableEndpointIsUnsettled(t *testing.T) {
	f, calls := userInfoFixture(t, signinClaims(), `{"sub":"signed-subject-9"}`, http.StatusOK)
	transport := f.config.HTTPClient.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "example.com:443" {
			return nil, errors.New("userinfo unreachable")
		}
		return dial(ctx, network, address)
	}
	assertion, err := completeSignin(t, f)
	if !errors.Is(err, oidc.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || calls.Load() != 0 || f.requests.Load() != 1 || f.hooks.Load() != 0 {
		t.Fatal("an unreachable UserInfo endpoint reached the token sink", err)
	}
}
