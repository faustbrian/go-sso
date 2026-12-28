package postgres

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionAuditAcknowledgementConfig selects audit's independent
// signer. Retain verification keys for the lifetime of their stored receipts.
type ProviderDeletionAuditAcknowledgementConfig struct {
	// CurrentKeyVersion selects the signer for new receipts.
	CurrentKeyVersion uint32
	// Keys holds the current signer and retained verification keys by version.
	Keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format redacts the entire keyring.
func (ProviderDeletionAuditAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionAuditAcknowledgementConfig(redacted)"))
}

// MarshalJSON prevents keyring serialization.
func (ProviderDeletionAuditAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionAuditAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionAuditAcknowledgement selects the exact retained audit
// source and an independent keyring. Install audit/postgres's receipt history
// first. This does not require any cache or session settlement configuration.
func (s *ProviderService) WithProviderDeletionAuditAcknowledgement(c ProviderDeletionAuditAcknowledgementConfig) (*ProviderService, error) {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if s == nil || s.pool == nil || s.deletion == nil || c.CurrentKeyVersion == 0 ||
		c.Keys[c.CurrentKeyVersion] == missing || len(c.Keys) > 64 {
		return nil, sso.ErrInvalidInput
	}
	retained := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.Keys))
	for version, key := range c.Keys {
		if version == 0 || key == missing {
			return nil, sso.ErrInvalidInput
		}
		retained[version] = key
	}
	selected := *s
	c.Keys = retained
	selected.deletionAuditAck = &c
	return &selected, nil
}

// WithProviderDeletionAuditConsumerApplication opts into application of the
// separately retained audit receipt to the provider's audit consumer. Install
// both phases of ProviderDeletionAuditConsumerMigrationSource first.
func (s *ProviderService) WithProviderDeletionAuditConsumerApplication() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletionAuditAck == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.applyDeletionAuditAck = true
	return &selected, nil
}
