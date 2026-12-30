package oidc_test

import (
	"context"
	"errors"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

// A TTL of exactly 24 hours is the longest accepted.
func TestRegistrationMetadataCacheAcceptsTheLongestTTL(t *testing.T) {
	config := oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource, TTL: 24 * time.Hour,
		Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
			return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}),
	}
	if _, err := oidc.NewRegistrationMetadataCache(config); err != nil {
		t.Fatal("a 24-hour TTL was refused", err)
	}
	config.TTL += time.Nanosecond
	if _, err := oidc.NewRegistrationMetadataCache(config); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a TTL past 24 hours was accepted", err)
	}
}

// A resolver that returns valid metadata beside an error is unavailable; the
// metadata is not used.
func TestRegistrationMetadataCacheRefusesMetadataReturnedWithAnError(t *testing.T) {
	metadata := cacheMetadata(t, "one")
	cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
		Issuer: cacheIssuer, DiscoveryURL: cacheSource,
		Resolver: cacheResolver(func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
			return metadata, errors.New("synthetic resolver failure")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource); !errors.Is(err, sso.ErrUnavailable) || got != (sso.OIDCStaticMetadata{}) {
		t.Fatal("metadata returned with an error was used", err)
	}
}

// A waiter whose clock reads before the shared resolution started receives
// ErrUnavailable instead of the snapshot.
func TestRegistrationMetadataCacheWaiterRefusesAClockBeforeTheFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		var readings atomic.Int32
		// Readings: leader start, waiter start, leader finish, waiter result.
		clock := func() time.Time {
			switch readings.Add(1) {
			case 3:
				return start.Add(time.Second)
			case 4:
				return start.Add(-time.Second)
			default:
				return start
			}
		}
		release := make(chan struct{})
		metadata := cacheMetadata(t, "one")
		cache, err := oidc.NewRegistrationMetadataCache(oidc.RegistrationMetadataCacheConfig{
			Issuer: cacheIssuer, DiscoveryURL: cacheSource, Clock: clock,
			Resolver: cacheResolver(func(ctx context.Context, _ string, _ url.URL) (sso.OIDCStaticMetadata, error) {
				select {
				case <-release:
				case <-ctx.Done():
					return sso.OIDCStaticMetadata{}, ctx.Err()
				}
				return metadata, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		leader, waiter := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			leader <- err
		}()
		synctest.Wait()
		go func() {
			got, err := cache.ResolveOIDCRegistrationMetadata(t.Context(), cacheIssuer, cacheSource)
			if err == nil && got != metadata {
				err = errors.New("the waiter received other metadata")
			}
			waiter <- err
		}()
		synctest.Wait()
		close(release)
		if err := <-leader; err != nil {
			t.Fatal("the leader lost its resolution", err)
		}
		if err := <-waiter; !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("a waiter clock before the flight received the snapshot", err)
		}
		if readings.Load() != 4 {
			t.Fatal("the clock was read", readings.Load(), "times, not 4")
		}
	})
}
