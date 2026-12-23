package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// Request-key custody retains only original correlation and its exclusive
// preparation deadline. Browser credentials, reasons, observed authority and
// grant bytes never enter it. Decryption grants no issuance or session custody.
type breakGlassIssueKeyedOwner struct {
	kernel.FeatureExecutionContributor
	service   *BreakGlassIssueKeyedService
	request   BreakGlassIssueKeyedRequest
	actor     identity.UserID
	intent    identity.RequestIntent
	deadline  time.Time
	candidate identity.CommandBinding
}

type breakGlassIssueKeyedStored struct {
	Binding  providerStoredBinding
	Deadline time.Time
}

var _ kernel.RequestKeyExpiryContributor = (*breakGlassIssueKeyedOwner)(nil)
var _ kernel.FeatureCommitContributor = (*breakGlassIssueKeyedOwner)(nil)

// Recovery validates the retained plan against this exact registered wrapper.
// Preserve the native final-check contract without inventing original authority
// or replacing its denial with a permissive wrapper-local check.
func (p *breakGlassIssueKeyedOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p == nil {
		return identity.ForbiddenError{}
	}
	final, ok := p.FeatureExecutionContributor.(kernel.FeatureCommitContributor)
	if !ok {
		return identity.ForbiddenError{}
	}
	return final.CheckFeatureCommit(ctx, w, command)
}

func breakGlassIssueKeyedIntent(r BreakGlassIssueKeyedRequest, issue *BreakGlassIssueService) (identity.RequestIntent, error) {
	if issue == nil || !validBreakGlassIssueReason(r.Reason) || issue.config.ReasonCommitmentKey == ([32]byte{}) {
		return identity.RequestIntent{}, sso.ErrInvalidInput
	}
	digest := providerLoginPayloadMAC(issue.config.ReasonCommitmentKey, 1, "identity.sso.break-glass.keyed-reason.v1",
		[]byte(r.Authentication.TenantID), []byte(r.Authentication.OrganizationID), []byte(r.Recipient),
		[]byte(strconv.FormatUint(r.PolicyVersion, 10)), []byte(r.Reason))
	fields := []identity.FeatureField{
		{Name: "tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Authentication.TenantID)}},
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Authentication.OrganizationID)}},
		{Name: "recipient", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Recipient)}},
		{Name: "policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.PolicyVersion}},
		{Name: "reason", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: issue.config.PolicyID}},
		{Name: "key-reference", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: issue.config.KeyReference}},
	}
	// A shortened expiry is part of the original request; the default keeps
	// the original seven-field intent unchanged.
	if !r.ExpiresAt.IsZero() {
		fields = append(fields, identity.FeatureField{Name: "expires-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: r.ExpiresAt}})
	}
	return identity.NewRequestIntent(fields)
}

func (*breakGlassIssueKeyedOwner) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: kernel.SSOBreakGlassIssueDescriptor(), Operation: kernel.SSOBreakGlassIssueOperation()}
}

func (p *breakGlassIssueKeyedOwner) scope() kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.request.Authentication.TenantID, ActorID: identity.ActorID(p.actor), ActorKind: authorization.SubjectUser,
		Method: "POST", RouteID: kernel.SSOBreakGlassIssueOperation().OperationID}
}

func (p *breakGlassIssueKeyedOwner) preparationDigest(b kernel.RequestKeyPreparationBinding) ([32]byte, error) {
	if p == nil || p.service == nil || p.service.issue == nil || !providerID(string(p.actor)) ||
		b.Namespace != p.service.config.RequestKeys.Namespace || b.PolicyVersion != p.service.issue.config.PolicyVersion ||
		b.Scope != p.scope() || b.Feature != p.registration() || b.Admission.FingerprintKeyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return [32]byte{}, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return [32]byte{}, sso.ErrInvalidInput
	}
	intent, err := breakGlassIssueKeyedIntent(p.request, p.service.issue)
	if err != nil {
		return [32]byte{}, err
	}
	fields, valid := intent.Fields()
	if !valid {
		return [32]byte{}, sso.ErrInvalidInput
	}
	// The native binding types deliberately reject generic JSON serialization.
	// Encode their complete scalar fields through the established native shape.
	frame, err := json.Marshal(struct {
		Namespace              string
		Scope                  kernel.RequestKeyScope
		Admission              kernel.RequestKeyAdmission
		Feature                kernel.FeatureRegistration
		Policy                 uint64
		Intent                 [32]byte
		Request                []identity.FeatureField
		PolicyID, KeyReference string
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest, fields, p.service.issue.config.PolicyID, p.service.issue.config.KeyReference})
	if err != nil {
		return [32]byte{}, sso.ErrInvalidInput
	}
	return sha256.Sum256(frame), nil
}

func (p *breakGlassIssueKeyedOwner) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	digest, err := p.preparationDigest(b)
	if err != nil {
		return envelope.Context{}, err
	}
	return envelope.NewContext(map[string]string{"owner": "sso/break-glass-issue", "profile": "keyed-browser-v1", "binding": hex.EncodeToString(digest[:])})
}

func (p *breakGlassIssueKeyedOwner) commandBinding(b kernel.RequestKeyPreparationBinding) (identity.CommandBinding, error) {
	digest, err := p.preparationDigest(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	op := kernel.SSOBreakGlassIssueOperation()
	// Keep the full digest inside the kernel audit's 64-byte URL-safe ceiling.
	// A direct command sharing this ID cannot substitute its receipt for a
	// prepared origin: the native journal compares the complete correlation.
	correlation := "sso-issue-keyed-v1_" + base64.RawURLEncoding.EncodeToString(digest[:])
	binding := identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: b.Scope.TenantID, UserID: p.request.Recipient,
		ActorID: b.Scope.ActorID, ActorKind: b.Scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(p.request.Authentication.OrganizationID), PolicyID: p.service.issue.config.PolicyID,
		PolicyVersion: b.PolicyVersion, CorrelationID: correlation}
	if binding.ValidateFor(op) != nil {
		return identity.CommandBinding{}, sso.ErrInvalidInput
	}
	return binding, nil
}

func (p *breakGlassIssueKeyedOwner) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.service == nil || validateBreakGlassIssueKeyedRequest(p.request) != nil || p.deadline.IsZero() {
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
	plain, err := json.Marshal(breakGlassIssueKeyedStored{Binding: providerStoredBinding(binding), Deadline: p.deadline.UTC()})
	defer clear(plain)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	sealed, err := p.service.issue.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.issue.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	wire, err := sealed.MarshalBinary()
	if err == nil {
		p.candidate = binding
	}
	return wire, err
}

func (p *breakGlassIssueKeyedOwner) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	binding, _, err := p.RestoreRequestKeyExpiry(ctx, b, wire)
	return binding, err
}

func (p *breakGlassIssueKeyedOwner) RestoreRequestKeyExpiry(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, time.Time, error) {
	if ctx == nil || len(wire) == 0 || len(wire) > 16<<10 {
		return identity.CommandBinding{}, time.Time{}, sso.ErrInvalidInput
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return identity.CommandBinding{}, time.Time{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	plain, err := p.service.issue.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > 8<<10 {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	var stored breakGlassIssueKeyedStored
	if json.Unmarshal(plain, &stored) != nil || stored.Deadline.IsZero() || stored.Deadline.Year() < 2000 || stored.Deadline.Year() > 9998 {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	binding := identity.CommandBinding(stored.Binding)
	expected, err := p.commandBinding(b)
	if err != nil || binding != expected {
		return identity.CommandBinding{}, time.Time{}, sso.ErrUnavailable
	}
	return binding, stored.Deadline, nil
}
