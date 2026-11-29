package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// WithConfirmationRetirement returns a copy that can observe an exact linked
// user's confirmation admission for native deletion cleanup. The policy must
// permit that service account's current command-admission decision. This adds
// no query or execution permission to the browser confirmation service.
func (s *ProviderSAMLIDPArrivalService) WithConfirmationRetirement(policy kernel.CommandQueryPolicy) (*ProviderSAMLIDPArrivalService, error) {
	if s == nil || s.admission == nil || policy.PolicyVersion != s.config.PolicyVersion || policy.Authorization == nil || policy.Clock == nil {
		return nil, sso.ErrInvalidInput
	}
	config := s.config.Coordinator
	config.QueryPolicy, config.AdmissionPolicy = nil, &policy
	observer, _, err := s.coordinatorWithConfig(&samlIDPArrivalPhase{service: s}, config)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	out := *s
	out.retirementObserver = observer
	return &out, nil
}

// RetireUnstartedSAMLIDPConfirmation erases the original pending browser
// custody of one exact IdP-initiated arrival after provider deletion. It
// requires current deletion authority, the opted-in arrival observer on the
// same primary and tenant, and both retirement schema versions. It preserves
// linked-user arrival history and never invents a successful confirmation,
// invokes the provider, or acknowledges a deletion consumer.
func (s *ProviderService) RetireUnstartedSAMLIDPConfirmation(ctx context.Context, arrival *ProviderSAMLIDPArrivalService, provider sso.ProviderID, cascade organization.CascadeID, pending identity.CommandID) error {
	if ctx == nil || s == nil || s.pool == nil || arrival == nil || arrival.admission == nil || arrival.admission.router == nil ||
		arrival.admission.router.pool != s.pool || arrival.admission.tenant != s.authentication.TenantID || arrival.retirementObserver == nil ||
		!providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(pending)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil || len(rawCascade) != 16 {
		return sso.ErrInvalidInput
	}
	var rawPending [16]byte
	n, err := base64.RawURLEncoding.Strict().Decode(rawPending[:], []byte(pending))
	if err != nil || n != len(rawPending) {
		return sso.ErrInvalidInput
	}

	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	prepared, alreadyRetired, err := s.prepareSAMLIDPConfirmationRetirement(ctx, arrival, provider, rawCascade, pending, rawPending, false)
	if err != nil || alreadyRetired {
		return providerError(ctx, err)
	}
	phase := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: rawCascade, prepared: prepared}
	return providerError(ctx, phase.execute(ctx, cascade, pending))
}

const prepareSAMLIDPConfirmationRetirementSQL = `SELECT a.user_id,a.binding_envelope,a.confirmation_key_version,a.browser_digest,a.form_digest,
 a.issued_at,a.expires_at,a.completed_at,a.completion_command_id,a.retired_at,a.retirement_command_id
 FROM sso_providers.saml_idp_confirmations a
 JOIN sso_providers.providers p ON p.tenant_id=a.tenant_id AND p.organization_id=a.organization_id AND p.provider_id=a.provider_id
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE a.tenant_id=$1 AND a.organization_id=$2 AND a.provider_id=$3 AND a.confirmation_id=$5
 AND NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareSAMLIDPConfirmationRetirement(ctx context.Context, arrival *ProviderSAMLIDPArrivalService,
	provider sso.ProviderID, rawCascade []byte, id identity.CommandID, rawPending [16]byte, observeOnly bool,
) (providerCustodyRetirement, bool, error) {
	var out providerCustodyRetirement
	var row samlIDPPendingArrivalRow
	var retiredAt *time.Time
	var retirementCommand []byte
	defer func() {
		clear(row.Envelope)
		clear(row.BrowserDigest)
		clear(row.FormDigest)
	}()
	tenant := s.authentication.TenantID
	err := s.pool.Raw().QueryRow(ctx, prepareSAMLIDPConfirmationRetirementSQL,
		string(tenant), s.updateOrganization, string(provider), rawCascade, rawPending[:]).
		Scan(&row.User, &row.Envelope, &row.KeyVersion, &row.BrowserDigest, &row.FormDigest,
			&row.IssuedAt, &row.ExpiresAt, &row.CompletedAt, &row.CompletionCommand, &retiredAt, &retirementCommand)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, identity.ForbiddenError{}
	}
	if err != nil {
		return out, false, err
	}
	if row.CompletedAt != nil || row.CompletionCommand != nil {
		return out, false, identity.ForbiddenError{}
	}
	if retiredAt != nil {
		_, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(retirementCommand))
		if err != nil || retiredAt.Before(row.IssuedAt) || row.Envelope != nil || row.KeyVersion != nil || row.BrowserDigest != nil || row.FormDigest != nil {
			return out, false, identity.UnavailableError{}
		}
		return out, true, nil
	}
	if observeOnly {
		return out, false, nil
	}
	if retirementCommand != nil || row.User == "" || row.KeyVersion == nil || *row.KeyVersion <= 0 || *row.KeyVersion > math.MaxUint32 ||
		len(row.Envelope) == 0 || len(row.BrowserDigest) != 32 || len(row.FormDigest) != 32 {
		return out, false, identity.UnavailableError{}
	}
	pending := samlIDPPendingArrival{
		Binding:  identity.CommandBinding{TenantID: tenant, UserID: identity.UserID(row.User), CommandID: id},
		Provider: provider, Organization: organization.ID(s.updateOrganization), Envelope: row.Envelope, KeyVersion: uint32(*row.KeyVersion),
		BrowserDigest: [32]byte(row.BrowserDigest), FormDigest: [32]byte(row.FormDigest), IssuedAt: row.IssuedAt.UTC(), ExpiresAt: row.ExpiresAt.UTC(),
	}
	completion, err := arrival.unstartedSAMLIDPCompletion(ctx, pending)
	if err != nil {
		return out, false, err
	}
	return providerCustodyRetirement{callback: completion, protocol: providerProtocolSAML,
		basis: providerLoginRetirementUnclaimedSAMLIDP, originalDigest: sha256.Sum256(row.Envelope), idpPending: rawPending}, false, nil
}

func (s *ProviderSAMLIDPArrivalService) unstartedSAMLIDPCompletion(ctx context.Context, pending samlIDPPendingArrival) (identity.CommandID, error) {
	aad, err := samlIDPArrivalAAD(pending)
	if err != nil {
		return "", identity.ForbiddenError{}
	}
	plain, err := s.payload.open(ctx, aad, pending.Envelope, 65536, 32768)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	origin, err := decodeSAMLIDPArrivalOrigin(plain, s.admission.verifyLogoutSubject != nil)
	if err != nil {
		return "", err
	}
	defer clear(origin.Proof)
	original := origin.Binding
	if original.ValidateFor(kernel.SSOSAMLIDPArrivalOperation()) != nil ||
		original.TenantID != pending.Binding.TenantID || original.UserID != pending.Binding.UserID ||
		original.CommandID != pending.Binding.CommandID || original.RecordID != string(original.CommandID) ||
		original.ActorKind != authorization.SubjectServiceAccount || original.ActorID != s.config.ActorID ||
		original.PolicyID != s.config.PolicyID || original.PolicyVersion != s.config.PolicyVersion ||
		origin.Route.ProviderID != pending.Provider || origin.Route.ProofKey.TenantID != original.TenantID ||
		origin.Route.ProofKey.OrganizationID != pending.Organization {
		return "", identity.ForbiddenError{}
	}
	pending.Binding = original
	completion, err := samlIDPConfirmationBinding(pending, s.config.ConfirmationKeys[pending.KeyVersion])
	if err != nil {
		return "", err
	}
	query := identity.RecoveryQuery{CommandID: completion.CommandID, TenantID: completion.TenantID, UserID: completion.UserID,
		ActorID: completion.ActorID, ActorKind: completion.ActorKind, OperationID: completion.OperationID, RecordID: completion.RecordID}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.PolicyVersion), Request: authorization.Request{
		Tenant:   authorization.TenantID(query.TenantID),
		Subject:  authorization.Subject{Kind: query.ActorKind, ID: authorization.SubjectID(query.ActorID)},
		Action:   authorization.Action(query.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(query.UserID)},
	}}
	observed, err := s.retirementObserver.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return "", err
	}
	if observed.Validate() != nil || !observed.Absent {
		return "", identity.ForbiddenError{}
	}
	return completion.CommandID, nil
}

// Confirmation admission holds the provider through its claim commit. Once this
// exact deletion is visible, the original confirmation cannot start a claim.
// Recheck both legal holds in Work and compare the original encrypted row.
const retireSAMLIDPConfirmationSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.provider_id FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ) UPDATE sso_providers.saml_idp_confirmations a
 SET retired_at=clock_timestamp(),retirement_command_id=$7,binding_envelope=NULL,confirmation_key_version=NULL,browser_digest=NULL,form_digest=NULL
 FROM deleted WHERE a.tenant_id=$1 AND a.organization_id=$2 AND a.provider_id=deleted.provider_id AND a.confirmation_id=$5
 AND a.completed_at IS NULL AND a.retired_at IS NULL AND sha256(a.binding_envelope)=$6`

func (p *providerCustodyRetirementPhase) applySAMLIDPConfirmationRetirement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	workCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(workCommand) != 16 || p.prepared.originalDigest == ([32]byte{}) || p.prepared.callback == "" {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	count, err := w.Exec(ctx, retireSAMLIDPConfirmationSQL, string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		p.prepared.idpPending[:], p.prepared.originalDigest[:], workCommand)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}
