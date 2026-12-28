package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

// ListProviderDeletionSessionCacheTargets returns revoked Identity session
// IDs directly, so neither a target nor its page may reach fmt, slog, JSON
// or text output.
func TestProviderDeletionSessionCacheTargetsRedactEveryRendering(t *testing.T) {
	target := ProviderDeletionSessionCacheTarget{IssuanceCommandID: "issuance", RevocationCommandID: "revocation", SessionID: "private-cached-session"}
	for name, tc := range map[string]struct {
		value    any
		redacted string
	}{
		"target": {target, "sso.postgres.ProviderDeletionSessionCacheTarget(redacted)"},
		"page":   {ProviderDeletionSessionCacheTargetPage{Targets: []ProviderDeletionSessionCacheTarget{target}}, "sso.postgres.ProviderDeletionSessionCacheTargetPage(redacted)"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(format, tc.value); got != tc.redacted {
					t.Fatalf("%s rendered %q", format, got)
				}
			}
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("cache", "value", tc.value)
			if text := out.String(); strings.Contains(text, "private-cached-session") || !strings.Contains(text, tc.redacted) {
				t.Fatalf("slog wrote %s", text)
			}
			if wire, err := json.Marshal(tc.value); wire != nil || !errors.Is(err, sso.ErrSensitiveSerialization) {
				t.Fatalf("JSON = %s, error = %v", wire, err)
			}
		})
	}
}

// The checkpoint proof commits to the confirmed prefix in the JSON shape
// it had before the targets refused serialization, so retries of
// journaled commands keep matching.
func TestProviderDeletionSessionCacheCommitmentKeepsItsEncoding(t *testing.T) {
	targets := []ProviderDeletionSessionCacheTarget{
		{IssuanceCommandID: "issuance-a", RevocationCommandID: "revocation-a", SessionID: "session-a"},
		{IssuanceCommandID: "issuance-b", RevocationCommandID: "revocation-b", SessionID: "session-b"},
	}
	got, err := providerDeletionSessionCacheCommitment(targets)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(`[{"IssuanceCommandID":"issuance-a","RevocationCommandID":"revocation-a","SessionID":"session-a"},{"IssuanceCommandID":"issuance-b","RevocationCommandID":"revocation-b","SessionID":"session-b"}]`))
	if got != want {
		t.Fatalf("commitment = %x, want %x", got, want)
	}
	if none, err := providerDeletionSessionCacheCommitment(nil); err != nil || none != sha256.Sum256([]byte("null")) {
		t.Fatalf("nil commitment = %x, %v", none, err)
	}
	if empty, err := providerDeletionSessionCacheCommitment(targets[:0]); err != nil || empty != sha256.Sum256([]byte("[]")) {
		t.Fatalf("empty commitment = %x, %v", empty, err)
	}
}
