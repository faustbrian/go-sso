package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

const providerDeletionSessionRequestProfile = "sso/provider-deletion-session/v1"

func (p *providerDeletionSessionPhase) requestScope(actor identity.UserID) kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.original.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser,
		Method: "POST", RouteID: p.registration().Operation.OperationID}
}

func (p *providerDeletionSessionPhase) commandBinding(scope kernel.RequestKeyScope, id identity.CommandID) identity.CommandBinding {
	op := p.registration().Operation
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: identity.UserID(scope.ActorID), ActorID: scope.ActorID,
		ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: p.original.SessionID, CorrelationID: string(id), PolicyID: p.service.config.PolicyID, PolicyVersion: p.service.config.PolicyVersion}
}

// The immutable mapping already holds the original command and keyed intent.
// Authenticate its binding and the full logical target through the existing
// request custody. The same scope opens any proved predecessor; the retry key
// selects its one successor. No operator or target bearer is retained here.
func (p *providerDeletionSessionPhase) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	actor, err := p.admission.session.Session.Bindings()
	if err != nil || b.Namespace != p.service.config.RequestKeys.Namespace || b.Scope != p.requestScope(actor.UserID) ||
		b.Feature != p.registration() || b.PolicyVersion != p.service.config.PolicyVersion ||
		b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, sso.ErrForbidden
	}
	frame, err := json.Marshal(struct {
		Namespace string
		Scope     kernel.RequestKeyScope
		Admission kernel.RequestKeyAdmission
		Feature   kernel.FeatureRegistration
		Policy    uint64
		PolicyID  string
		Intent    [32]byte
		Target    []identity.FeatureField
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, p.service.config.PolicyID, b.IntentDigest, p.scopeFields()})
	if err != nil {
		return envelope.Context{}, sso.ErrUnavailable
	}
	hash := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"owner": providerDeletionSessionRequestProfile, "binding": hex.EncodeToString(hash[:])})
}

func (p *providerDeletionSessionPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	_, expected, err := p.intent()
	if err != nil {
		return nil, err
	}
	got, ok := intent.Fields()
	want, _ := expected.Fields()
	if !ok || !reflect.DeepEqual(got, want) {
		return nil, sso.ErrForbidden
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte(providerDeletionSessionRequestProfile),
		KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return sealed.MarshalBinary()
}

func (p *providerDeletionSessionPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	aad, err := p.requestContext(b)
	if err != nil || len(wire) == 0 || len(wire) > len(providerDeletionSessionRequestProfile)+providerEnvelopeOverheadMaximumBytes {
		return zero, sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return zero, sso.ErrForbidden
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, []byte(providerDeletionSessionRequestProfile)) {
		return zero, sso.ErrForbidden
	}
	return p.commandBinding(b.Scope, b.Admission.CommandID), nil
}

func (p *providerDeletionSessionPhase) requireFailedSessionCommand(ctx context.Context, coordinator *kernel.Coordinator,
	prior identity.RecoveryQuery, caller authorization.DecisionContext,
) error {
	registration := p.registration()
	input, wire, err := coordinator.QueryRequestPreparation(ctx, prior, caller, registration, p)
	defer clear(wire)
	if err != nil {
		return providerError(ctx, err)
	}
	original, err := p.RestoreRequestKey(ctx, input, wire)
	if err != nil || providerRecovery(original) != prior {
		return sso.ErrForbidden
	}
	state, err := coordinator.QueryCommand(ctx, prior, caller)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if state.Binding == original && state.Feature != nil && *state.Feature == registration.Operation && state.Outcome == identity.CommitOutcomeNotCommitted {
		return nil
	}
	if err != nil {
		return providerError(ctx, err)
	}
	return sso.ErrConflict
}
