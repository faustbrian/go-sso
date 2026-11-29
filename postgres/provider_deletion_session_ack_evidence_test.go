package postgres

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestProviderDeletionSessionAcknowledgementFrozenSources(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, manifestProtocol string
		version, streams, want           int16
	}{
		{"OIDC SP", "oidc", "oidc", 1, 1, 1},
		{"OAuth2 SP", "oauth2", "oauth2", 1, 1, 1},
		{"SAML both streams", "saml", "saml", 1, 3, 3},
		{"SAML cannot omit IdP", "saml", "saml", 1, 1, 0},
		{"SAML cannot omit SP", "saml", "saml", 1, 2, 0},
		{"empty cannot establish inapplicability", "saml", "saml", 1, 0, 0},
		{"protocol mismatch", "saml", "oidc", 1, 1, 0},
		{"unknown profile", "oidc", "oidc", 2, 1, 0},
		{"missing profile", "oidc", "oidc", 0, 1, 0},
		{"unknown protocol", "unknown", "unknown", 1, 1, 0},
		{"unexpected stream", "oidc", "oidc", 1, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := providerDeletionSessionAcknowledgementRequiredSources(tc.protocol, tc.manifestProtocol, tc.version, tc.streams)
			if tc.want == 0 {
				if got != 0 || !errors.Is(err, sso.ErrUnavailable) {
					t.Fatalf("unproved frozen applicability returned %d, %v", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("frozen applicability returned %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestProviderDeletionSessionAcknowledgementRequiresExhaustedPositiveRevision(t *testing.T) {
	const source = "AQEBAQEBAQEBAQEBAQEBAQ"
	for _, tc := range []struct {
		name            string
		revision, count int64
		after           string
		exhausted       bool
		want            uint64
		err             error
	}{
		{"empty exhausted stream", 1, 0, "", true, 1, nil},
		{"settled exhausted stream", 3, 2, source, true, 3, nil},
		{"maximum native revision", math.MaxInt64, 1, source, true, math.MaxInt64, nil},
		{"unfinished stream", 2, 1, source, false, 0, sso.ErrConflict},
		{"zero revision", 0, 0, "", true, 0, sso.ErrUnavailable},
		{"negative revision", -1, 0, "", true, 0, sso.ErrUnavailable},
		{"negative count", 1, -1, source, true, 0, sso.ErrUnavailable},
		{"cursor without settled source", 1, 0, source, true, 0, sso.ErrUnavailable},
		{"settled source without cursor", 1, 1, "", true, 0, sso.ErrUnavailable},
		{"invalid source cursor", 1, 1, "invalid", true, 0, sso.ErrUnavailable},
		{"empty unproved stream", 1, 0, "", false, 0, sso.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := providerDeletionSessionAcknowledgementRevision(tc.revision, tc.count, tc.after, tc.exhausted)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("source evidence returned %d, %v; want %d, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestProviderDeletionSessionAcknowledgementEvidenceExactSourceSet(t *testing.T) {
	base := providerDeletionSessionAcknowledgementEvidence{EventID: strings.Repeat("a", 64), EventSchemaMajor: 1, SPRevision: 2}
	for _, tc := range []struct {
		name     string
		required int16
		change   func(*providerDeletionSessionAcknowledgementEvidence)
		valid    bool
	}{
		{"SP only", 1, func(*providerDeletionSessionAcknowledgementEvidence) {}, true},
		{"SAML both", 3, func(e *providerDeletionSessionAcknowledgementEvidence) { e.IDPRevision = 4 }, true},
		{"missing SP", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.SPRevision = 0 }, false},
		{"missing IdP", 3, func(*providerDeletionSessionAcknowledgementEvidence) {}, false},
		{"unexpected IdP", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.IDPRevision = 4 }, false},
		{"no frozen streams", 0, func(*providerDeletionSessionAcknowledgementEvidence) {}, false},
		{"unknown frozen stream", 5, func(*providerDeletionSessionAcknowledgementEvidence) {}, false},
		{"missing trigger", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.EventID = "" }, false},
		{"malformed trigger", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.EventID = strings.Repeat("z", 64) }, false},
		{"noncanonical trigger", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.EventID = strings.Repeat("A", 64) }, false},
		{"unknown event major", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.EventSchemaMajor = 2 }, false},
		{"unknown event minor", 1, func(e *providerDeletionSessionAcknowledgementEvidence) { e.EventSchemaMinor = 1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := base
			tc.change(&evidence)
			err := evidence.validate(tc.required)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, sso.ErrUnavailable) {
				t.Fatalf("exact evidence validation returned %v; valid=%t", err, tc.valid)
			}
		})
	}
}
