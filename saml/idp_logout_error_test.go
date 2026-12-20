package saml_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestIDPLogoutErrorRetainsEverySelectedLocalOutcomeAndCause(t *testing.T) {
	for _, cause := range []error{sso.ErrForbidden, sso.ErrUnavailable, context.Canceled, context.DeadlineExceeded} {
		for _, state := range []string{"not-committed", "committed", "unknown"} {
			local := []saml.LocalRevocation{
				{SessionID: "original-first-session", Version: 7, Committed: state == "committed", ReconciliationRequired: state == "unknown"},
				{SessionID: "original-second-session", Version: 12, Committed: state == "committed", ReconciliationRequired: state == "unknown"},
			}
			err := fmt.Errorf("consumer: %w", saml.IDPLogoutError{LocalRevocations: local, Cause: cause})
			projected, ok := errors.AsType[saml.IDPLogoutError](err)
			if !ok || !reflect.DeepEqual(projected.LocalRevocations, local) || !errors.Is(err, cause) {
				t.Fatal("plural error lost a selected local outcome or original cause")
			}
		}
	}
}

func TestIDPLogoutErrorRedactsAllSessionsAndCause(t *testing.T) {
	const sensitive = "private-original-session-and-provider-failure"
	err := saml.IDPLogoutError{LocalRevocations: []saml.LocalRevocation{{SessionID: sensitive, Version: 2, Committed: true}}, Cause: errors.New(sensitive)}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(verb, err), sensitive) {
			t.Fatal("plural logout error disclosed custody")
		}
	}
	if strings.Contains(err.Error(), sensitive) || strings.Contains(err.LogValue().String(), sensitive) {
		t.Fatal("plural logout diagnostic disclosed custody")
	}
	if wire, e := json.Marshal(err); len(wire) != 0 || !errors.Is(e, saml.ErrSensitiveSerialization) {
		t.Fatal("plural logout error serialized custody")
	}
	if wire, e := err.MarshalText(); len(wire) != 0 || !errors.Is(e, saml.ErrSensitiveSerialization) {
		t.Fatal("plural logout error text serialized custody")
	}
	if _, selected := errors.AsType[saml.IDPLogoutError](error(saml.InvalidLogoutRequestError{})); selected {
		t.Fatal("invalid request fabricated plural local authority")
	}
}
