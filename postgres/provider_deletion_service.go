package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

const providerDeleteOperation = "identity.sso.provider.delete"
const providerDeletionRequested = "enterprise_provider.deletion_requested.v1"

var providerDeletionConsumers = [...]string{
	"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit",
}

// ProviderDeleteAuthorization observes current org:sso-write authority for the
// organization selected by the trusted native caller. It runs outside the
// protected transaction; the original actor epoch and exclusive deadline must
// remain current at Apply and final commit. It is not an idempotency witness.
type ProviderDeleteAuthorization interface {
	ObserveProviderDeleteAuthorization(context.Context, authorization.DecisionContext, uint64) (ProviderDeleteAuthorizationEvidence, error)
}

// ProviderDeleteAuthorizationEvidence is the exact, scoped policy observation
// used by the deletion owner. It does not authorize another provider action.
type ProviderDeleteAuthorizationEvidence = ProviderUpdateAuthorizationEvidence

// ProviderDeletionConfig selects the native deletion-request profile. The
// full nine-consumer manifest is required even when a consumer is unavailable;
// the supplied version and fingerprint do not acknowledge any work. The
// original deadline is sampled on the primary and cannot be renewed on retry.
type ProviderDeletionConfig struct {
	Authorization          ProviderDeleteAuthorization
	ConsumerContracts      map[string]kernel.StatusConsumerContract
	MaximumCascadeDuration time.Duration
}

// WithProviderDeletion opts an organization-bound copy into native deletion
// admission. Install the protocol, tombstone, organization deletion projector,
// paired SSO projector and pending receipt migrations before selecting it. It
// does not install a route, run migrations or claim cleanup is available.
func (s *ProviderService) WithProviderDeletion(c ProviderDeletionConfig) (*ProviderService, error) {
	if s == nil || s.pool == nil || !providerID(s.updateOrganization) || c.Authorization == nil ||
		len(c.ConsumerContracts) != len(providerDeletionConsumers) || c.MaximumCascadeDuration < time.Hour ||
		c.MaximumCascadeDuration > 30*24*time.Hour || c.MaximumCascadeDuration%time.Microsecond != 0 {
		return nil, sso.ErrInvalidInput
	}
	owner := reflect.ValueOf(c.Authorization)
	if owner.Kind() == reflect.Pointer && owner.IsNil() {
		return nil, sso.ErrInvalidInput
	}
	contracts := make(map[string]kernel.StatusConsumerContract, len(providerDeletionConsumers))
	for _, consumer := range providerDeletionConsumers {
		contract := c.ConsumerContracts[consumer]
		if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
			return nil, sso.ErrInvalidInput
		}
		contracts[consumer] = contract
	}
	primary, err := organizationpg.NewRepository(s.pool, organizationpg.Config{MaximumDuration: s.config.MaximumDuration, Clock: s.config.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	bound := *s
	c.ConsumerContracts = contracts
	bound.config.Organizations = primary
	bound.deletion = &c
	return &bound, nil
}

func (s *ProviderService) admitDelete(ctx context.Context) (providerAdmission, error) {
	if s.deletion == nil {
		return providerAdmission{}, sso.ErrForbidden
	}
	return s.admitProviderPolicyWrite(ctx, s.deletion.Authorization.ObserveProviderDeleteAuthorization)
}

func (s *ProviderService) deleteRequestKeys() kernel.RequestKeyConfig {
	keys := s.config.RequestKeys
	namespace := sha256.Sum256([]byte(keys.Namespace))
	keys.Namespace = "sso-provider-delete." + hex.EncodeToString(namespace[:])
	return keys
}

// ProviderDelete permanently denies one exact provider revision and returns
// the original generation-one pending cascade on matching scoped repeat. The
// ordinary authorization and existing counter policy still apply. No provider
// call, terminal event or cleanup acknowledgement is made by this operation.
func (s *ProviderService) ProviderDelete(ctx context.Context, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	out, err := s.providerDeleteNative(ctx, r)
	return out, sso.ProviderDeleteV1Error(err)
}

// providerDeleteNative is ProviderDelete before its error is mapped onto the v1 variant.
func (s *ProviderService) providerDeleteNative(ctx context.Context, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	return s.providerDelete(ctx, r, "")
}

// RetryProviderDelete starts or recovers one successor for an exact deletion
// whose original command is authoritatively NotCommitted. The failed command
// ID is produced by the recovery call, not an idempotency key or authority.
// An unknown or in-progress attempt must be reconciled with its original
// method and arguments. A committed command cannot anchor a new attempt.
func (s *ProviderService) RetryProviderDelete(ctx context.Context, r sso.ProviderDeleteRequest, failed identity.CommandID) (sso.ProviderDeleteResult, error) {
	out, err := s.retryProviderDeleteNative(ctx, r, failed)
	return out, sso.ProviderDeleteV1Error(err)
}

// retryProviderDeleteNative is RetryProviderDelete before its error is mapped onto the v1 variant.
func (s *ProviderService) retryProviderDeleteNative(ctx context.Context, r sso.ProviderDeleteRequest, failed identity.CommandID) (sso.ProviderDeleteResult, error) {
	if _, err := identity.ParseCommandID(string(failed)); err != nil {
		return sso.ProviderDeleteResult{}, sso.ErrInvalidInput
	}
	return s.providerDelete(ctx, r, failed)
}

func (s *ProviderService) providerDelete(ctx context.Context, r sso.ProviderDeleteRequest, failed identity.CommandID) (sso.ProviderDeleteResult, error) {
	var zero sso.ProviderDeleteResult
	if s == nil || s.pool == nil || ctx == nil || !providerID(s.updateOrganization) || r.Validate() != nil || r.ExpectedVersion == math.MaxUint64 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	bound, err := admission.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	version := strconv.FormatUint(r.ExpectedVersion, 10)
	selectorBytes, err := json.Marshal([4]string{s.updateOrganization, r.ProviderID, version, string(failed)})
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	selector, err := kernel.NewCanonicalRequestKey(selectorBytes)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	fields := []identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.updateOrganization}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.ProviderID}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: version}},
		{Name: "policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.config.PolicyID}},
	}
	if s.deletionSessionSources {
		fields = append(fields, identity.FeatureField{Name: "session-source-profile", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: providerDeletionSessionSourceProfile}})
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	p := &ProviderContributor{service: s, request: providerCommandInput{OrganizationID: s.updateOrganization},
		admission: admission, intent: intent, deletion: &providerDeletion{request: r}}
	defer func() { clear(p.configuration); clear(p.deletion.predecessorEnvelope) }()
	if err := s.composeProvider(p); err != nil {
		return zero, err
	}
	op := p.operation()
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}
	query := s.kernelDecisionFor(bound.UserID, "identity.user", string(bound.UserID), op.OperationID)
	if failed != "" {
		prior := identity.RecoveryQuery{CommandID: failed, TenantID: bound.TenantID, UserID: bound.UserID,
			ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: r.ProviderID}
		if err := p.requireFailedProviderCommand(ctx, prior, query, registration); err != nil {
			return zero, err
		}
	}
	scope := kernel.RequestKeyScope{TenantID: bound.TenantID, ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	caller := s.kernelDecisionFor(bound.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	key, retained, err := p.coordinator.ResolvePreparedCanonicalRequest(ctx, scope, selector, nil, intent, caller, registration, p)
	defer clear(retained)
	if err != nil {
		if p.failure != nil {
			return zero, providerError(ctx, p.failure)
		}
		return zero, providerError(ctx, err)
	}
	original, err := p.RestoreRequestKey(ctx, key, retained)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	var completion identity.CommandResult
	recovering := p.binding != original
	if recovering {
		completion, err = p.coordinator.RecoverPreparedFeatureCommand(ctx, providerRecovery(original), query, registration, p)
	} else {
		var plan kernel.CommandPlan
		plan, err = p.plan(false)
		if err == nil {
			completion, err = p.coordinator.ExecutePreparedFeature(ctx, p.command, plan)
			s.config.Hooks.after(ctx, p.hookProposal, completion)
		}
	}
	if recovering && ctx.Err() == nil && completion.Binding == original && completion.Feature != nil && completion.Feature.Operation == op &&
		completion.Outcome == identity.CommitOutcomeNotCommitted {
		return zero, identity.NotCommittedError{CommandID: original.CommandID}
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if completion.Outcome != identity.CommitOutcomeCommitted {
		return zero, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	if completion.Binding != original || completion.Feature == nil || completion.Feature.Operation != op ||
		completion.Feature.BeforeVersion != r.ExpectedVersion || completion.Feature.AfterVersion != r.ExpectedVersion+1 {
		return zero, sso.ErrUnavailable
	}
	// Read and disclose only with independently current ordinary authorization.
	// A denied disclosure never undoes the acknowledged tombstone.
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return p.readDeletionReceipt(ctx, original)
}
