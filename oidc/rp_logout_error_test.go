package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

func TestRPLogoutProviderErrorsRequireOriginalCorrelation(t *testing.T) {
	profile, err := oidc.NewRPLogoutProfile(logoutWireProfile())
	if err != nil {
		t.Fatal(err)
	}
	state := oidc.NewRPLogoutState([32]byte{1})
	for _, scenario := range []struct {
		code string
		kind oidc.RPLogoutProviderErrorKind
	}{
		{"access_denied", oidc.RPLogoutProviderDenied},
		{"invalid_request", oidc.RPLogoutProviderInvalidRequest},
		{"server_error", oidc.RPLogoutProviderUnavailable},
		{"temporarily_unavailable", oidc.RPLogoutProviderUnavailable},
		{"private-provider-error", oidc.RPLogoutProviderUnknown},
	} {
		t.Run(scenario.code, func(t *testing.T) {
			query := url.Values{"state": {state.Encode()}, "error": {scenario.code}, "error_description": {"private-description"}}
			callback, err := oidc.ParseRPLogoutCallback(query.Encode())
			if err != nil {
				t.Fatal(err)
			}
			err = callback.ProviderErrorFor(t.Context(), profile, state, logoutWireProfile().CallbackURI)
			provider, ok := errors.AsType[*oidc.RPLogoutProviderError](err)
			if !ok || provider.Kind() != scenario.kind {
				t.Fatal("correlated provider refusal lost its closed category", err)
			}
			for _, value := range []any{provider, callback} {
				if strings.Contains(fmt.Sprintf("%#v", value), "private-") {
					t.Fatal("provider-selected text escaped classification")
				}
				if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
					t.Fatal("provider error permitted implicit serialization")
				}
			}
			for _, failure := range []struct {
				state oidc.RPLogoutState
				route string
			}{
				{oidc.NewRPLogoutState([32]byte{2}), logoutWireProfile().CallbackURI},
				{state, "https://rp.example/foreign"},
			} {
				err := callback.ProviderErrorFor(t.Context(), profile, failure.state, failure.route)
				if !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("uncorrelated provider error acquired policy authority", err)
				}
				if _, ok := errors.AsType[*oidc.RPLogoutProviderError](err); ok {
					t.Fatal("uncorrelated return exposed a provider classification")
				}
			}
		})
	}
	callback, err := oidc.ParseRPLogoutCallback("state=" + state.Encode())
	if err != nil || callback.ProviderErrorFor(t.Context(), profile, state, logoutWireProfile().CallbackURI) != nil {
		t.Fatal("successful correlated return became a provider error")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := callback.ProviderErrorFor(ctx, profile, state, logoutWireProfile().CallbackURI); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled correlation did not stop", err)
	}
	if err := (oidc.RPLogoutCallback{}).ProviderErrorFor(t.Context(), profile, state, logoutWireProfile().CallbackURI); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero callback acquired completion authority", err)
	}
}
