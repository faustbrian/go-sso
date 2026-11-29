package postgres

import (
	"encoding/base64"
	"math"

	identity "github.com/faustbrian/go-identity"
)

func verifyProviderDeletionSCIMOrganizationProof(stored storedProviderDeletionSCIMConsumer, expected identity.LifecycleAcknowledgementSpecV1,
	command identity.CommandID, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	return verifySignedProviderDeletionConsumerProof(stored, expected, command, keys)
}

// The signed event must match the native row that owns it. The proof codec
// alone does not say which command applied the consumer.
func verifySignedProviderDeletionConsumerProof(stored storedProviderDeletionSCIMConsumer, expected identity.LifecycleAcknowledgementSpecV1,
	command identity.CommandID, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if stored.state != "applied" || stored.event != expected.EventID || stored.at == nil || stored.at.IsZero() ||
		stored.at.UnixMicro() != expected.OccurredAtMicroseconds || stored.keyVersion == nil || *stored.keyVersion < 1 || *stored.keyVersion > math.MaxUint32 ||
		len(stored.command) != 16 || base64.RawURLEncoding.EncodeToString(stored.command) != string(command) {
		return zero, identity.UnavailableError{}
	}
	version := uint32(*stored.keyVersion)
	ack, err := identity.ParseLifecycleAcknowledgementV1(stored.wire, keys[version])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	got := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: r.CascadeID, Generation: r.Generation, ConsumerID: r.ConsumerID, ContractVersion: r.ContractVersion,
		EventProfile: r.EventProfile, EventID: r.EventID, EventSchemaMajor: r.EventSchemaMajor, EventSchemaMinor: r.EventSchemaMinor,
		CheckpointVersion: r.CheckpointVersion, MutationVersion: r.MutationVersion, Status: r.Status,
		LimitationCode: r.LimitationCode, OccurredAtMicroseconds: r.OccurredAtMicroseconds,
	}
	if r.EvidenceKeyVersion != version || got != expected {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}
