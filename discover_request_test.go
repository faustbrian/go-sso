package sso_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

// A discovery request carries the user's email or domain. Like every other
// request type it refuses JSON and text encodings, so the address cannot leak
// through a log or audit serializer.
func TestDiscoverRequestRefusesSerialization(t *testing.T) {
	request := sso.DiscoverRequest{EmailOrDomain: "person@example.com"}
	if data, err := json.Marshal(request); !errors.Is(err, sso.ErrSensitiveSerialization) || strings.Contains(string(data), "person@example.com") {
		t.Fatal("a discovery request was serialized to JSON", string(data), err)
	}
	marshaler, ok := any(request).(encoding.TextMarshaler)
	if !ok {
		t.Fatal("a discovery request has no refusing MarshalText")
	}
	if data, err := marshaler.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
		t.Fatal("a discovery request was serialized to text", string(data), err)
	}
}
