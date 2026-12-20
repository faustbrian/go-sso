package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// domainChallengeOriginalCommand freezes custody, never authorization. Only an
// existing native cookie selection can build it; Work must still recheck the
// original session, synchronizer, current policy and organization-owned claim.
// Every original invocation receives an internal unique command, not a public
// idempotency key. A continuation retains this exact opaque command.
func domainChallengeOriginalCommand(service *ProviderService, original session.Session, intent kernel.SSODomainChallengeIntent) (identity.Command, error) {
	if service == nil || service.directoryBrowser == nil || service.updateOrganization != intent.OrganizationID || !service.directoryBrowser.valid(original, true) {
		return identity.Command{}, sso.ErrForbidden
	}
	bound, err := original.Bindings()
	if err != nil || bound.TenantID != service.authentication.TenantID {
		return identity.Command{}, sso.ErrForbidden
	}
	fields, err := kernel.SSODomainChallengeFields(intent)
	if err != nil {
		return identity.Command{}, sso.ErrInvalidInput
	}
	source, err := sessionpg.OriginalSessionFields(original)
	if err != nil {
		return identity.Command{}, sso.ErrForbidden
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		return identity.Command{}, sso.ErrUnavailable
	}
	operation := kernel.SSODomainChallengeOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: bound.TenantID, UserID: bound.UserID,
		ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, RecordID: intent.ClaimID,
		PolicyID: service.config.PolicyID, PolicyVersion: service.config.PolicyVersion, CorrelationID: string(commandID)}
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: append(source, fields...)}, service.authentication.Bearer)
	if err != nil {
		return identity.Command{}, sso.ErrInvalidInput
	}
	return command, nil
}

// This producer remains package-private until Kernel selects the closed proof
// generation profile and Organization consumes its exact selected generation.
// Restoring authenticates original custody only; it grants no reveal authority.
func restoreDomainChallengePreparation(ctx context.Context, store *domainChallengeGenerationStore, command identity.Command, wire []byte, now time.Time) ([]byte, error) {
	if now.IsZero() {
		return nil, sso.ErrInvalidInput
	}
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if !ok {
		return nil, sso.ErrForbidden
	}
	prepared, err := authenticateDomainChallengePrepared(ctx, store, spec.Binding, intent, wire)
	if err != nil {
		return nil, err
	}
	if now.Before(prepared.IssuedAt) || !now.Before(prepared.ExpiresAt) {
		return nil, sso.ErrForbidden
	}
	return bytes.Clone(wire), nil
}

func authenticateDomainChallengePrepared(ctx context.Context, store *domainChallengeGenerationStore, binding identity.CommandBinding, intent kernel.SSODomainChallengeIntent, wire []byte) (domainChallengeGenerationPrepared, error) {
	var zero domainChallengeGenerationPrepared
	if ctx == nil || store == nil || store.config.Envelope == nil || store.config.MaximumDuration <= 0 || store.config.MaximumDuration > 5*time.Second || len(wire) == 0 || len(wire) > 96<<10 {
		return zero, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	var prepared domainChallengeGenerationPrepared
	if json.Unmarshal(wire, &prepared) != nil {
		return zero, sso.ErrForbidden
	}
	canonical, err := json.Marshal(prepared)
	if err != nil || !bytes.Equal(canonical, wire) || prepared.Intent != intent || identity.CommandBinding(prepared.Binding) != binding ||
		prepared.Digest == ([32]byte{}) || len(prepared.Ciphertext) == 0 || len(prepared.Ciphertext) > 65536 ||
		prepared.IssuedAt.IsZero() || !prepared.IssuedAt.Equal(prepared.IssuedAt.UTC().Truncate(time.Microsecond)) ||
		!prepared.ExpiresAt.Equal(prepared.ExpiresAt.UTC().Truncate(time.Microsecond)) ||
		!prepared.ExpiresAt.After(prepared.IssuedAt) || prepared.ExpiresAt.Sub(prepared.IssuedAt) > 24*time.Hour {
		return zero, sso.ErrForbidden
	}
	aad, err := domainChallengeGenerationContext(prepared)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(prepared.Ciphertext)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, store.config.MaximumDuration)
	defer cancel()
	plain, err := store.config.Envelope.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return zero, storeError(bounded, err)
	}
	if len(plain) == 0 || len(plain) > 16<<10 || sha256.Sum256(plain) != prepared.Digest {
		return zero, sso.ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	return prepared, nil
}
