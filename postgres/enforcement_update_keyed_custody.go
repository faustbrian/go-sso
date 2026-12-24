package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// Only original correlation and code-free transition input enter the existing
// kernel mapping. No cookie, CSRF, TOTP observation or current authority is saved.
type enforcementUpdateKeyedOwner struct {
	kernel.FeatureExecutionContributor
	service   *EnforcementUpdateKeyedService
	request   EnforcementUpdateKeyedRequest
	actor     identity.UserID
	intent    identity.RequestIntent
	candidate identity.CommandBinding
}

type enforcementUpdateKeyedStored struct {
	Binding providerStoredBinding
	// Request is the v1 correlation digest of the whole original request and
	// key, which excludes the command ID.
	Request string
}

var _ kernel.RequestKeyRecoveryContributor = (*enforcementUpdateKeyedOwner)(nil)

// enforcementUpdateKeyedIntent binds the whole v1 request: its correlation
// digest covers the key, organization, expected version, mode and both
// declared sets in canonical order.
func enforcementUpdateKeyedIntent(r EnforcementUpdateKeyedRequest, declared enforcementV1Declaration, policyID, keyReference string) (identity.RequestIntent, error) {
	request, err := enforcementUpdateKeyedRequestDigest(r, declared)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Authentication.TenantID)}},
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Authentication.OrganizationID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedVersion}},
		{Name: "mode", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Mode.Name()}},
		{Name: "request", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: request}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: policyID}},
		{Name: "key-reference", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: keyReference}},
	})
}

func enforcementUpdateKeyedRequestDigest(r EnforcementUpdateKeyedRequest, declared enforcementV1Declaration) (string, error) {
	digest, err := enforcementV1Correlation(r.v1Request(""), declared)
	if err != nil {
		return "", sso.ErrInvalidInput
	}
	return digest, nil
}

func (p *enforcementUpdateKeyedOwner) preparationDigest(b kernel.RequestKeyPreparationBinding) ([32]byte, error) {
	if p == nil || p.service == nil || p.service.activation == nil || p.actor == "" ||
		b.Namespace != p.service.config.RequestKeys.Namespace || b.PolicyVersion != p.service.config.RequestKeys.Policy.PolicyVersion ||
		b.Scope.TenantID != p.request.Authentication.TenantID || b.Scope.ActorID != identity.ActorID(p.actor) || b.Scope.ActorKind != authorization.SubjectUser ||
		b.Scope.Method != "POST" || b.Scope.RouteID != enforcementAdminUpdate.OperationID ||
		b.Feature != (kernel.FeatureRegistration{Contributor: enforcementAdminContributor, Operation: enforcementAdminUpdate}) ||
		b.Admission.FingerprintKeyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return [32]byte{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return [32]byte{}, sso.ErrInvalidInput
	}
	frame, err := json.Marshal(struct {
		Namespace              string
		Scope                  kernel.RequestKeyScope
		Admission              kernel.RequestKeyAdmission
		Feature                kernel.FeatureRegistration
		Policy                 uint64
		Intent                 [32]byte
		PolicyID, KeyReference string
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest, p.service.activation.policyID, p.service.config.KeyReference})
	if err != nil {
		return [32]byte{}, sso.ErrInvalidInput
	}
	return sha256.Sum256(frame), nil
}

func (p *enforcementUpdateKeyedOwner) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	digest, err := p.preparationDigest(b)
	if err != nil {
		return envelope.Context{}, err
	}
	return envelope.NewContext(map[string]string{"owner": "sso/enforcement-update", "profile": "keyed-browser-v1", "binding": hex.EncodeToString(digest[:])})
}

func (p *enforcementUpdateKeyedOwner) commandBinding(b kernel.RequestKeyPreparationBinding) (identity.CommandBinding, error) {
	digest, err := p.preparationDigest(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	// The native journal compares the complete binding. Distinguish this exact
	// prepared intent from direct-Go commands, whose correlation remains their
	// command ID, so an independent native transition cannot become keyed proof.
	// Work.StageAudit's work_audit.go:auditSafeID allows at most 64 URL-safe
	// bytes. Compact encoding retains the complete digest within that profile.
	correlation := "sso-enforce-keyed-v1_" + base64.RawURLEncoding.EncodeToString(digest[:])
	binding := identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: b.Scope.TenantID, UserID: p.actor, ActorID: b.Scope.ActorID, ActorKind: b.Scope.ActorKind,
		OperationID: enforcementAdminUpdate.OperationID, RecordID: string(p.request.Authentication.OrganizationID), SchemaID: enforcementAdminUpdate.SchemaID, SchemaVersion: enforcementAdminUpdate.SchemaVersion,
		PolicyID: p.service.activation.policyID, PolicyVersion: b.PolicyVersion, CorrelationID: correlation}
	if binding.ValidateFor(enforcementAdminUpdate) != nil {
		return identity.CommandBinding{}, sso.ErrInvalidInput
	}
	return binding, nil
}

func (p *enforcementUpdateKeyedOwner) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.service == nil || validateEnforcementUpdateKeyedRequest(p.request) != nil {
		return nil, sso.ErrInvalidInput
	}
	fields, valid := intent.Fields()
	want, expected := p.intent.Fields()
	if !valid || !expected || !reflect.DeepEqual(fields, want) {
		return nil, sso.ErrInvalidInput
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	binding, err := p.commandBinding(b)
	if err != nil {
		return nil, err
	}
	request, err := enforcementUpdateKeyedRequestDigest(p.request, p.request.declaration())
	if err != nil {
		return nil, err
	}
	stored := enforcementUpdateKeyedStored{providerStoredBinding(binding), request}
	plain, err := json.Marshal(stored)
	defer clear(plain)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	wire, err := sealed.MarshalBinary()
	if err == nil {
		p.candidate = binding
	}
	return wire, err
}

func (p *enforcementUpdateKeyedOwner) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	if ctx == nil || len(wire) == 0 || len(wire) > 16<<10 {
		return identity.CommandBinding{}, sso.ErrInvalidInput
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > 8<<10 {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	var stored enforcementUpdateKeyedStored
	if json.Unmarshal(plain, &stored) != nil {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	binding := identity.CommandBinding(stored.Binding)
	expected, err := p.commandBinding(b)
	request, requestErr := enforcementUpdateKeyedRequestDigest(p.request, p.request.declaration())
	if err != nil || requestErr != nil || binding != expected || stored.Request != request {
		return identity.CommandBinding{}, sso.ErrUnavailable
	}
	return binding, nil
}
