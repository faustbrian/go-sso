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
	ack, err := readSignedProviderDeletionConsumerProof(stored, command, keys)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if providerDeletionAcknowledgementSpec(ack) != expected {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func readSignedProviderDeletionConsumerProof(stored storedProviderDeletionSCIMConsumer, command identity.CommandID,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if stored.state != "applied" || stored.at == nil || stored.at.IsZero() ||
		stored.keyVersion == nil || *stored.keyVersion < 1 || *stored.keyVersion > math.MaxUint32 ||
		len(stored.command) != 16 || base64.RawURLEncoding.EncodeToString(stored.command) != string(command) {
		return zero, identity.UnavailableError{}
	}
	version := uint32(*stored.keyVersion)
	ack, err := identity.ParseLifecycleAcknowledgementV1(stored.wire, keys[version])
	r := ack.Record()
	if err != nil || r.EvidenceKeyVersion != version || r.EventID != stored.event || r.OccurredAtMicroseconds != stored.at.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func providerDeletionAcknowledgementSpec(ack identity.LifecycleAcknowledgementV1) identity.LifecycleAcknowledgementSpecV1 {
	r := ack.Record()
	return identity.LifecycleAcknowledgementSpecV1{
		CascadeID: r.CascadeID, Generation: r.Generation, ConsumerID: r.ConsumerID, ContractVersion: r.ContractVersion,
		EventProfile: r.EventProfile, EventID: r.EventID, EventSchemaMajor: r.EventSchemaMajor, EventSchemaMinor: r.EventSchemaMinor,
		CheckpointVersion: r.CheckpointVersion, MutationVersion: r.MutationVersion, Status: r.Status,
		LimitationCode: r.LimitationCode, OccurredAtMicroseconds: r.OccurredAtMicroseconds,
	}
}
