package oauth2_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oauth2"
)

// The coordinator stamps ObservedAt on database time, which may lead the
// service clock. New and the callback admission must both admit it.
func TestAdapterAdmitsCallbackObservedOnALeadingClock(t *testing.T) {
	f := newAdapterFixture(t)
	f.config.Callback.ObservedAt = f.config.Clock.Now().Add(100 * time.Millisecond)
	svc, err := oauth2.New(f.config)
	if err != nil {
		t.Fatal("New denied a callback observed 100ms ahead of its clock:", err)
	}
	var adapter sso.ProtocolAdapter = svc
	if _, err := adapter.Start(t.Context(), authorization(f.config.Transaction)); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(f.config.Profile.Profile.Issuer), MaximumBytes: 4096}); err != nil {
		t.Fatal("callback admission denied a callback observed 100ms ahead of its clock:", err)
	}
}
