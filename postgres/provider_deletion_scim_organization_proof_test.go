package postgres

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestProviderDeletionSCIMOrganizationProofBindsOriginalRow(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
	appliedCommand := identity.CommandID("AgICAgICAgICAgICAgICAg")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(appliedCommand))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 2000).UTC()
	version := int64(7)
	spec := identity.LifecycleAcknowledgementSpecV1{CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 3,
		ConsumerID: "scim/organization", ContractVersion: 2, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: strings.Repeat("a", 64), EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
	marshal := func(s identity.LifecycleAcknowledgementSpecV1) []byte {
		t.Helper()
		a, err := identity.SealLifecycleAcknowledgementV1(s, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := a.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	stored := storedProviderDeletionSCIMConsumer{state: "applied", event: spec.EventID, command: raw, at: &at, keyVersion: &version, wire: marshal(spec)}
	got, err := verifyProviderDeletionSCIMOrganizationProof(stored, spec, appliedCommand, keys)
	if err != nil || got.Record().ConsumerID != "scim/organization" {
		t.Fatal("exact original signed row was not accepted", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"signed SCIM sibling", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "scim" }},
		{"another generation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{"another contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{"another event", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
		{"another checkpoint", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion++ }},
		{"different time", func(s *identity.LifecycleAcknowledgementSpecV1) { s.OccurredAtMicroseconds++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			other, wrong := spec, stored
			variant.change(&other)
			wrong.wire = marshal(other)
			if got, err := verifyProviderDeletionSCIMOrganizationProof(wrong, spec, appliedCommand, keys); !errors.Is(err, identity.UnavailableError{}) || got.Record().Digest != ([32]byte{}) {
				t.Fatal("unrelated signed row was disclosed", err)
			}
		})
	}
	if got, err := verifyProviderDeletionSCIMOrganizationProof(stored, spec, "AwMDAwMDAwMDAwMDAwMDAw", keys); !errors.Is(err, identity.UnavailableError{}) || got.Record().Digest != ([32]byte{}) {
		t.Fatal("another command borrowed the original proof", err)
	}
}
