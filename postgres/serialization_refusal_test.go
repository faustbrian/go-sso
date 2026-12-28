package postgres

import (
	"encoding"
	"encoding/json"
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

// These values redact Format and carry session, command or key identifiers
// in exported fields. JSON and text encodings must refuse them as well, so a
// log or audit serializer cannot write the fields out.
func TestFormatRedactedValuesRefuseSerialization(t *testing.T) {
	revocation := saml.LocalRevocation{SessionID: "session-secret", Version: 3, Committed: true}
	for name, value := range map[string]any{
		"ProviderSAMLLogoutRedirectResult":       ProviderSAMLLogoutRedirectResult{ProviderSAMLLogoutStartResult: ProviderSAMLLogoutStartResult{LocalRevocation: revocation}},
		"ProviderSAMLIDPLogoutRelayResult":       ProviderSAMLIDPLogoutRelayResult{ProviderSAMLIDPLogoutResult: ProviderSAMLIDPLogoutResult{LocalRevocations: []saml.LocalRevocation{revocation}}},
		"Config":                                 Config{KeyReference: "key-reference"},
		"ProviderOIDCLocalDispositionRequest":    ProviderOIDCLocalDispositionRequest{ProviderID: "provider", Rotation: "rotation-command"},
		"DirectorySyncSCIMDeletionDirectoryWork": DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: "generation-command"},
	} {
		t.Run(name, func(t *testing.T) {
			if data, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
				t.Fatalf("JSON = %s, error = %v", data, err)
			}
			marshaler, ok := value.(encoding.TextMarshaler)
			if !ok {
				t.Fatal("no refusing MarshalText")
			}
			if data, err := marshaler.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
				t.Fatalf("text = %s, error = %v", data, err)
			}
		})
	}
}
