package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

type providerCustodyRetirement struct {
	callback       identity.CommandID
	protocol       string
	basis          providerCustodyRetirementBasis
	originalDigest [32]byte
	terminal       []byte
	idpPending     [16]byte
	logoutSubject  *samlLogoutSubjectRetirement
	logoutRequest  *samlLogoutRequestRetirement
}

type providerCustodyRetirementBasis uint8

const (
	providerLoginRetirementUnclaimed providerCustodyRetirementBasis = iota + 1
	providerLoginRetirementReconciled
	providerLoginRetirementUnclaimedSAMLIDP
	providerRetirementSAMLLogoutSubject
	providerRetirementSAMLLogoutSubjectRevoked
	providerRetirementSAMLLogoutSubjectExpired
	providerRetirementSAMLLogoutRequest
	providerRetirementSAMLLogoutRequestExpired
	providerLoginRetirementObserveNonIssuance // evidence only, never execute retirement Work
)

// The committed deletion effect binds the tombstone to this exact provider.
// The unique start key bounds the login read; no callback identity is inspected
// until this statement has observed local denial and both hold authorities.
const prepareUnstartedProviderLoginSQL = `SELECT l.tenant_id,l.organization_id,l.provider_id,
 l.provider_version::text,l.credential_generation::text,l.mapping_version::text,
 l.start_command_id,l.callback_command_id,l.state_key_version,l.state_digest,
 l.pkce_key_version,l.pkce_commitment,l.binding_envelope,l.issued_at,l.expires_at,
 l.completed_at,l.verifier_envelope IS NOT NULL,statement_timestamp(),l.protocol
 FROM sso_providers.login_transactions l
 JOIN sso_providers.providers p
 ON p.tenant_id=l.tenant_id AND p.organization_id=l.organization_id AND p.provider_id=l.provider_id
 JOIN sso_providers.provider_deletion_cascades c
 ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e
 ON e.command_id=c.command_id AND e.tenant_id=p.tenant_id
 AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE l.tenant_id=$1 AND l.organization_id=$2 AND l.provider_id=$3 AND l.start_command_id=$5
 AND l.protocol IN ('oidc','oauth2','saml') AND p.protocol=l.protocol AND NOT p.enabled
 AND p.deletion_cascade_id=$4::bytea AND c.state='pending'
 AND p.metadata_version=c.aggregate_version AND p.metadata_version>l.provider_version
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareProviderLoginRetirement(ctx context.Context, login *ProviderLoginService, provider sso.ProviderID, rawCascade []byte, start identity.CommandID, basis providerCustodyRetirementBasis) (prepared providerCustodyRetirement, already bool, err error) {
	deny := func() (providerCustodyRetirement, bool, error) {
		return providerCustodyRetirement{}, false, sso.ErrForbidden
	}
	if s == nil || ctx == nil || s.pool == nil || s.pool.Raw() == nil || login == nil || login.router == nil ||
		login.router.pool != s.pool || login.config.TenantID != s.authentication.TenantID || !providerID(s.updateOrganization) ||
		!providerID(string(provider)) || len(rawCascade) != 16 {
		return deny()
	}
	if _, err := identity.ParseCommandID(string(start)); err != nil {
		return deny()
	}
	var found providerLoginCallbackLookup
	row := &found.Row
	var providerVersion, credentialGeneration, mappingVersion, callback, protocol string
	var stateKey int64
	var pkceKey *int64
	var stateDigest, pkceCommitment, wire []byte
	defer func() {
		clear(stateDigest)
		clear(pkceCommitment)
		clear(wire)
		clear(found.Binding.Proof)
	}()
	var hasVerifier bool
	err = s.pool.Raw().QueryRow(ctx, prepareUnstartedProviderLoginSQL,
		string(s.authentication.TenantID), s.updateOrganization, string(provider), rawCascade, string(start)).Scan(
		&row.TenantID, &row.OrganizationID, &row.ProviderID, &providerVersion, &credentialGeneration, &mappingVersion,
		&row.StartCommandID, &callback, &stateKey, &stateDigest, &pkceKey, &pkceCommitment, &wire,
		&row.IssuedAt, &row.ExpiresAt, &found.CompletedAt, &hasVerifier, &found.ObservedAt, &protocol)
	if err != nil {
		return providerCustodyRetirement{}, false, providerError(ctx, err)
	}
	if basis == providerLoginRetirementObserveNonIssuance && found.CompletedAt == nil {
		return providerCustodyRetirement{}, false, nil
	}
	for _, field := range []struct {
		text  string
		value *uint64
	}{{providerVersion, &row.ProviderVersion}, {credentialGeneration, &row.CredentialGeneration}, {mappingVersion, &row.MappingVersion}} {
		*field.value, err = strconv.ParseUint(field.text, 10, 64)
		if err != nil || *field.value == 0 || strconv.FormatUint(*field.value, 10) != field.text {
			return deny()
		}
	}
	row.IssuedAt, row.ExpiresAt = row.IssuedAt.UTC(), row.ExpiresAt.UTC()
	found.ObservedAt = found.ObservedAt.UTC()
	// SQL retains all protocol names; existing OIDC envelope AAD omits it.
	row.Protocol = protocol
	if protocol == providerProtocolOIDC {
		row.Protocol = ""
	}
	if selected, _ := providerLoginCryptoProtocol(row.Protocol); selected == "" || selected != protocol || !login.payload.readyFor(row.Protocol) {
		return deny()
	}
	if row.TenantID != login.config.TenantID || row.OrganizationID != s.updateOrganization || row.ProviderID != string(provider) ||
		row.StartCommandID != start || stateKey < 1 || stateKey > 4294967295 || len(stateDigest) != 32 ||
		found.ObservedAt.IsZero() || found.ObservedAt.Before(row.IssuedAt) {
		return deny()
	}
	var verifierKey uint32
	if protocol == providerProtocolSAML {
		if pkceKey != nil || pkceCommitment != nil || hasVerifier {
			return deny()
		}
	} else {
		if pkceKey == nil || *pkceKey < 1 || *pkceKey > 4294967295 || len(pkceCommitment) != 32 || (found.CompletedAt == nil) != hasVerifier {
			return deny()
		}
		verifierKey = uint32(*pkceKey)
	}
	// Retirement does not use the original expiry as callback authority.
	if found.CompletedAt == nil {
		found.Binding, err = login.payload.openCommittedBinding(ctx, *row, wire)
	} else {
		completed := found.CompletedAt.UTC()
		if completed.Before(row.IssuedAt) || completed.After(found.ObservedAt) {
			return deny()
		}
		found.Binding, err = login.payload.openProviderLoginProtocolCallbackTerminal(ctx, *row, wire, row.Protocol)
	}
	if err != nil {
		return providerCustodyRetirement{}, false, providerError(ctx, err)
	}
	metadata := found.Binding.Metadata
	if metadata.Input.Link != nil || string(metadata.CallbackCommand) != callback || metadata.StateKey != uint32(stateKey) ||
		metadata.PKCEKey != verifierKey || !hmac.Equal(metadata.StateDigest[:], stateDigest) ||
		protocol != providerProtocolSAML && !hmac.Equal(metadata.PKCECommitment[:], pkceCommitment) {
		return deny()
	}
	// Reconstruct the same callback scope as newProviderLoginCallbackCommand,
	// retaining the sealed start actor rather than substituting the admin.
	phase := &providerLoginPhase{service: login, protocol: row.Protocol}
	binding := metadata.Input.Command
	if binding.ValidateFor(phase.operation()) != nil {
		return deny()
	}
	operation := providerLoginCallbackPayloadOperation(metadata.Input)
	binding.CommandID, binding.CorrelationID = metadata.CallbackCommand, string(metadata.CallbackCommand)
	binding.RecordID = string(start)
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = operation.OperationID, operation.SchemaID, operation.SchemaVersion
	if binding.ValidateFor(operation) != nil {
		return deny()
	}
	coordinator, _, err := login.coordinator(phase)
	if err != nil {
		return providerCustodyRetirement{}, false, providerError(ctx, err)
	}
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID,
		UserID: binding.UserID, AnonymousFlowID: binding.AnonymousFlowID, ActorID: binding.ActorID, ActorKind: binding.ActorKind,
		OperationID: binding.OperationID, RecordID: binding.RecordID, LinkMode: binding.LinkMode}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(login.policyVersion), Request: authorization.Request{
		Tenant:   authorization.TenantID(binding.TenantID),
		Subject:  authorization.Subject{Kind: binding.ActorKind, ID: authorization.SubjectID(binding.ActorID)},
		Action:   authorization.Action(binding.OperationID),
		Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(binding.AnonymousFlowID)},
	}}
	observed, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	switch basis {
	case providerLoginRetirementUnclaimed:
		// A claimed callback with a canonical terminal record can never become
		// unstarted again: refuse it definitely, whatever error accompanies
		// the record, so callers do not retry this basis forever.
		if observed.Validate() == nil && !observed.Absent {
			return deny()
		}
		if err != nil {
			return providerCustodyRetirement{}, false, providerError(ctx, err)
		}
		if observed.Validate() != nil {
			return deny()
		}
	case providerLoginRetirementReconciled:
		if !reconciledProviderLogin(observed, binding, protocol, err) {
			if err != nil && observed.Validate() != nil {
				return providerCustodyRetirement{}, false, providerError(ctx, err)
			}
			return deny()
		}
	case providerLoginRetirementObserveNonIssuance:
		if observed.Validate() != nil {
			if err != nil {
				return providerCustodyRetirement{}, false, providerError(ctx, err)
			}
			return deny()
		}
		if !(observed.Absent && err == nil) &&
			!reconciledProviderLogin(observed, binding, protocol, err) {
			return deny()
		}
		return providerCustodyRetirement{callback: metadata.CallbackCommand}, true, nil
	default:
		return deny()
	}
	prepared.callback, prepared.protocol, prepared.basis = metadata.CallbackCommand, protocol, basis
	prepared.originalDigest = sha256.Sum256(wire)
	if found.CompletedAt != nil {
		return prepared, true, nil
	}
	prepared.terminal, err = login.payload.sealProviderLoginCorrelationTerminal(ctx, *row, metadata, row.Protocol)
	if err != nil {
		clear(prepared.terminal)
		return providerCustodyRetirement{}, false, providerError(ctx, err)
	}
	return prepared, false, nil
}

func reconciledProviderLogin(observed kernel.CommandAdmission, binding identity.CommandBinding, protocol string, err error) bool {
	record := observed.Record
	var dependencyFailure identity.UnavailableError
	// The canonical reader returns a valid record with this classified error
	// only for dependency-failure: the callback's known-noncommit receipt. A
	// backend error, an expired lease, and an unresolved claim have no such
	// valid terminal record and cannot select this retirement path.
	if observed.Validate() != nil || observed.Absent || !errors.As(err, &dependencyFailure) ||
		record.Outcome != identity.CommitOutcomeNotCommitted || record.Binding != binding || record.Feature == nil {
		return false
	}
	return reconciledCallbackOperation(protocol, *record.Feature)
}

// reconciledCallbackOperation reports whether op is the protocol's callback
// operation, as its callback command is built.
func reconciledCallbackOperation(protocol string, op identity.FeatureOperation) bool {
	switch protocol {
	case providerProtocolSAML:
		return op == kernel.SSOSAMLSigninOperation()
	case providerProtocolOAuth2:
		return op == kernel.SSOOAuth2SigninOperation()
	case providerProtocolOIDC:
		// The kernel keeps the OIDC callback operation unexported; the
		// record carries the operation this package's callback command was
		// built with, so compare against that same builder.
		return op == providerOIDCCallbackOperation()
	}
	return false
}
