package oidc

import (
	"context"
	"fmt"
	"net/url"
	"reflect"
	"sync"
	"time"

	"github.com/faustbrian/go-sso"
)

// RegistrationMetadataResolver supplies validated configuration for one
// deployment-approved issuer/source. Implementations must preserve the bounded,
// exact-pair HTTPS resolution contract of RegistrationMetadataFetcher, honor
// cancellation, and remain available for the cache's lifetime. They supply no
// authentication, native command or registration authority.
type RegistrationMetadataResolver interface {
	ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error)
}

// RegistrationMetadataCacheConfig opts one approved pairing into bounded
// configuration reuse. Resolver is required; it remains caller-owned. TTL zero
// selects one hour; explicit values must be between five minutes and 24 hours.
// Clock nil selects time.Now; a supplied clock must be concurrency-safe.
// Configuration is snapshotted without I/O. No cache is installed implicitly.
type RegistrationMetadataCacheConfig struct {
	Issuer       string
	DiscoveryURL url.URL
	Resolver     RegistrationMetadataResolver
	TTL          time.Duration
	Clock        func() time.Time
}

// RegistrationMetadataCache retains at most one immutable metadata snapshot for
// one exact approved pairing. Copies share the same synchronization owner. It
// starts no goroutines and holds no lock while resolving or invoking Clock.
// Native keyed retries, authorization and persisted metadata remain with SSO;
// this cache only avoids repeating configuration resolution across callers.
type RegistrationMetadataCache struct {
	issuer, source string
	resolver       RegistrationMetadataResolver
	ttl            time.Duration
	clock          func() time.Time
	state          *registrationMetadataCacheState
}

// mu owns the snapshot and current resolution. The leader alone writes a
// flight's result, then closes done before releasing waiters. No result fields
// change after done closes; a failed flight is shared but never retained.
type registrationMetadataCacheState struct {
	mu       sync.Mutex
	snapshot registrationMetadataCacheSnapshot
	flight   *registrationMetadataCacheFlight
}

type registrationMetadataCacheSnapshot struct {
	metadata             sso.OIDCStaticMetadata
	startedAt, expiresAt time.Time
}

type registrationMetadataCacheFlight struct {
	done     chan struct{}
	snapshot registrationMetadataCacheSnapshot
	err      error
}

// NewRegistrationMetadataCache validates the same approved-pair configuration as
// NewRegistrationMetadataFetcher and installs no network/client policy of its
// own. The configured resolver must retain that policy. TTL bounds and default
// follow REFERENCE_CONFIGURATION.md's oauth.discovery_cache_ttl catalog row.
// A nil/typed-nil resolver or invalid pairing/TTL returns sso.ErrInvalidInput.
func NewRegistrationMetadataCache(config RegistrationMetadataCacheConfig) (*RegistrationMetadataCache, error) {
	if _, err := NewRegistrationMetadataFetcher(config.Issuer, config.DiscoveryURL); err != nil || config.Resolver == nil {
		return nil, sso.ErrInvalidInput
	}
	value := reflect.ValueOf(config.Resolver)
	switch value.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		if value.IsNil() {
			return nil, sso.ErrInvalidInput
		}
	case reflect.Invalid, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128,
		reflect.Array, reflect.String, reflect.Struct, reflect.UnsafePointer:
		// Other kinds preserve the existing no-op behavior.
	}
	if config.TTL == 0 {
		config.TTL = time.Hour
	}
	if config.TTL < 5*time.Minute || config.TTL > 24*time.Hour {
		return nil, sso.ErrInvalidInput
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	return &RegistrationMetadataCache{
		issuer: config.Issuer, source: config.DiscoveryURL.String(), resolver: config.Resolver,
		ttl: config.TTL, clock: config.Clock, state: new(registrationMetadataCacheState),
	}, nil
}

// ResolveOIDCRegistrationMetadata checks the exact original pairing and caller
// context before using a cached result. A miss shares one synchronous resolution
// with concurrent callers, each bounded by its own context and five seconds.
// Expiry is measured from resolution start, never extended by a cache hit.
// Failed, invalid, expired or backward-clock results return no stale metadata;
// upstream diagnostics are replaced by sso.ErrUnavailable. Cancellation and
// deadlines retain their context errors. A later distinct call may try again.
// A waiting caller's cancellation never cancels another caller's resolution.
// The cache contains endpoint configuration only, not keys or their validity.
func (cache *RegistrationMetadataCache) ResolveOIDCRegistrationMetadata(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
	if cache == nil || cache.state == nil || ctx == nil {
		return sso.OIDCStaticMetadata{}, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return sso.OIDCStaticMetadata{}, err
	}
	if issuer != cache.issuer || source.String() != cache.source {
		return sso.OIDCStaticMetadata{}, sso.ErrForbidden
	}
	work, cancel := context.WithTimeout(ctx, registrationMetadataTimeout)
	defer cancel()
	now := cache.clock()
	if err := work.Err(); err != nil {
		return sso.OIDCStaticMetadata{}, err
	}
	if now.IsZero() {
		return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
	}
	state := cache.state
	state.mu.Lock()
	for state.snapshot.metadata != (sso.OIDCStaticMetadata{}) && now.Before(state.snapshot.startedAt) {
		// Another caller can publish a snapshot after this caller samples
		// Clock. Confirm a fresh observation against that same snapshot before
		// treating the older sample as a real clock regression.
		observed := state.snapshot
		state.mu.Unlock()
		now = cache.clock()
		if err := work.Err(); err != nil {
			return sso.OIDCStaticMetadata{}, err
		}
		if now.IsZero() {
			return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}
		state.mu.Lock()
		if state.snapshot == observed && now.Before(observed.startedAt) {
			state.snapshot = registrationMetadataCacheSnapshot{}
			state.mu.Unlock()
			return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}
	}
	if state.snapshot.metadata != (sso.OIDCStaticMetadata{}) {
		if now.Before(state.snapshot.expiresAt) {
			metadata := state.snapshot.metadata
			state.mu.Unlock()
			return metadata, nil
		}
		state.snapshot = registrationMetadataCacheSnapshot{}
	}
	if current := state.flight; current != nil {
		state.mu.Unlock()
		select {
		case <-work.Done():
			return sso.OIDCStaticMetadata{}, work.Err()
		case <-current.done:
			return cache.flightResult(work, current, cache.clock())
		}
	}
	flight := &registrationMetadataCacheFlight{done: make(chan struct{})}
	state.flight = flight
	state.mu.Unlock()

	metadata, err := cache.resolve(work, issuer, source)
	finished := cache.clock()
	if work.Err() != nil {
		// Only the leader owns this context. Independent waiters receive an
		// unavailable shared resolution, not another caller's cancellation.
		err = sso.ErrUnavailable
	}
	if err == nil && (finished.IsZero() || finished.Before(now) || !finished.Before(now.Add(cache.ttl))) {
		err = sso.ErrUnavailable
	}
	state.mu.Lock()
	if err == nil {
		flight.snapshot = registrationMetadataCacheSnapshot{metadata: metadata, startedAt: now, expiresAt: now.Add(cache.ttl)}
		state.snapshot = flight.snapshot
	}
	flight.err = err
	state.flight = nil
	close(flight.done)
	state.mu.Unlock()
	return cache.flightResult(work, flight, finished)
}

func (cache *RegistrationMetadataCache) resolve(ctx context.Context, issuer string, source url.URL) (metadata sso.OIDCStaticMetadata, err error) {
	defer func() {
		if recover() != nil {
			metadata, err = sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}
	}()
	metadata, err = cache.resolver.ResolveOIDCRegistrationMetadata(ctx, issuer, source)
	spec, validation := metadata.Spec()
	if err != nil || validation != nil || spec.Issuer != cache.issuer {
		return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
	}
	return metadata, nil
}

func (cache *RegistrationMetadataCache) flightResult(ctx context.Context, flight *registrationMetadataCacheFlight, now time.Time) (sso.OIDCStaticMetadata, error) {
	if err := ctx.Err(); err != nil {
		return sso.OIDCStaticMetadata{}, err
	}
	if flight.err != nil {
		return sso.OIDCStaticMetadata{}, flight.err
	}
	if now.IsZero() || now.Before(flight.snapshot.startedAt) || !now.Before(flight.snapshot.expiresAt) {
		return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
	}
	return flight.snapshot.metadata, nil
}

func (RegistrationMetadataCacheConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oidc.RegistrationMetadataCacheConfig(redacted)"))
}
func (RegistrationMetadataCacheConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (RegistrationMetadataCacheConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (RegistrationMetadataCache) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oidc.RegistrationMetadataCache(redacted)"))
}
func (RegistrationMetadataCache) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (RegistrationMetadataCache) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
