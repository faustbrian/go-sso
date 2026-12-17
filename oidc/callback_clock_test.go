package oidc_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

// The coordinator stamps ObservedAt on database time, which may lead the
// service clock. New and the callback admission must both admit it.
func TestSigninAdapterAdmitsCallbackObservedOnALeadingClock(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.Callback.ObservedAt = signinNow.Add(100 * time.Millisecond)
	svc, err := oidc.New(f.config)
	if err != nil {
		t.Fatal("New denied a callback observed 100ms ahead of its clock:", err)
	}
	var adapter sso.ProtocolAdapter = svc
	tx := f.config.Transaction
	if _, err := adapter.Start(t.Context(), sso.ProtocolStartCommand{Transaction: tx, Provider: sso.Provider{
		ID: "provider", OrganizationID: "org", Protocol: "oidc", Version: 9, MappingVersion: 4, Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Complete(t.Context(), sso.ProtocolCallback{Transaction: tx, Payload: f.body(signinState, "https://issuer.example"), MaximumBytes: 4096}); err != nil {
		t.Fatal("callback admission denied a callback observed 100ms ahead of its clock:", err)
	}
}
