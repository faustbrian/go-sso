package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const providerDeletionSessionAckProfile = "sso/provider-deletion-session-ack/v1"
const providerDeletionSessionApplyProfile = "sso/provider-deletion-apply-session-ack/v1"
const providerDeletionSessionCacheApplyProfile = "sso/provider-deletion-apply-session-cache-ack/v1"
const providerDeletionSessionAckSubject = "sso_provider_session_settlement"

type providerDeletionSessionAckPhase struct {
	service                  *ProviderService
	store                    *sessionpg.Repository
	admission                providerAdmission
	raw                      []byte
	failed                   identity.CommandID
	scope                    sessionpg.SSOProviderDeletionAcknowledgementScope
	binding                  identity.CommandBinding
	command                  identity.Command
	applyReceipt             bool
	cache                    *providerDeletionSessionCacheConsumerEvidence
	audit                    *providerDeletionAuditWork
	orgRoles                 *providerDeletionOrganizationRoleWork
	authorizationApplication *providerDeletionAuthorizationApplicationEvidence
	authorizationCache       *providerDeletionAuthorizationCacheEvidence
	organizationApplication  *providerDeletionOrganizationApplicationEvidence
	scimRetirement           *providerDeletionSCIMRetirementWork
	scimSettlement           *providerDeletionSCIMSettlementWork
	scimMembership           *providerDeletionSCIMMembershipWork
	scimDirectoryTeam        *providerDeletionSCIMDirectoryTeamWork
	scimMembershipGrant      *providerDeletionSCIMMembershipGrantWork
	scimOrganization         *providerDeletionSCIMOrganizationWork
	oidcCredential           *providerDeletionOIDCCredentialWork
	settlementVersion        uint64
	settlementEvent          string
	settlementAuthProjection [32]byte
	resume                   identity.CommandID
}

func (p *providerDeletionSessionAckPhase) Descriptor() kernel.ContributorDescriptor {
	if p.settlementVersion != 0 {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}
	}
	if p.authorizationCache != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-authorization-cache-ack", Version: 1}
	}
	if p.acknowledgesSSOOIDC() {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-sso-oidc-ack", Version: 1}
	}
	if p.oidcCredential != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-retire-oidc-credential", Version: 1}
	}
	if p.scimOrganization != nil {
		return organizationpg.SSOProviderDirectoryExhaustionDescriptor()
	}
	if p.scimMembershipGrant != nil {
		return organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor()
	}
	if p.scimDirectoryTeam != nil {
		return organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor()
	}
	if p.scimMembership != nil {
		if p.scimMembership.sourceOnly {
			return organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementDescriptor()
		}
		return organizationpg.SSOProviderDeletionDirectoryMembershipRemovalDescriptor()
	}
	if p.scimSettlement != nil {
		return scimpg.SSOProviderConnectionSettlementDescriptor()
	}
	if p.scimRetirement != nil {
		return scimpg.SSOProviderDeletionConnectionRetirementDescriptor()
	}
	if p.authorizationApplication != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-authorization-ack", Version: 1}
	}
	if p.organizationApplication != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-organization-ack", Version: 1}
	}
	if p.orgRoles != nil {
		return organizationpg.SSOProviderDeletionRoleRetirementDescriptor()
	}
	if p.audit != nil {
		return p.audit.descriptor()
	}
	if p.cache != nil {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-session-cache-ack", Version: 1}
	}
	if p.applyReceipt {
		return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-session-ack", Version: 1}
	}
	return sessionpg.SSOProviderDeletionAcknowledgementDescriptor()
}

func (p *providerDeletionSessionAckPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *providerDeletionSessionAckPhase) operation() identity.FeatureOperation {
	if p.settlementVersion != 0 {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
			SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
			VersionPolicy: identity.FeatureVersionSequential}
	}
	if p.authorizationCache != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-authorization-cache-ack",
			SchemaID: "sso-provider-deletion-apply-authorization-cache-ack-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
	}
	if p.acknowledgesSSOOIDC() {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-sso-oidc-ack",
			SchemaID: "sso-provider-deletion-apply-sso-oidc-ack-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
	}
	if p.oidcCredential != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-oidc-credential",
			SchemaID: "sso-provider-deletion-retire-oidc-credential-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
	}
	if p.scimOrganization != nil {
		return organizationpg.SSOProviderDirectoryExhaustionOperation()
	}
	if p.scimMembershipGrant != nil {
		return organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementOperation()
	}
	if p.scimDirectoryTeam != nil {
		return organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementOperation()
	}
	if p.scimMembership != nil {
		if p.scimMembership.sourceOnly {
			return organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementOperation()
		}
		return organizationpg.SSOProviderDeletionDirectoryMembershipRemovalOperation()
	}
	if p.scimSettlement != nil {
		return scimpg.SSOProviderConnectionSettlementOperation()
	}
	if p.scimRetirement != nil {
		return scimpg.SSOProviderDeletionConnectionRetirementOperation()
	}
	if p.authorizationApplication != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-authorization-ack", SchemaID: "sso-provider-deletion-apply-authorization-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	if p.organizationApplication != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-organization-ack",
			SchemaID: "sso-provider-deletion-apply-organization-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	if p.orgRoles != nil {
		return organizationpg.SSOProviderDeletionRoleRetirementOperation()
	}
	if p.audit != nil {
		return p.audit.operation()
	}
	if p.cache != nil {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-session-cache-ack",
			SchemaID: "sso-provider-deletion-apply-session-cache-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	if p.applyReceipt {
		return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-session-ack",
			SchemaID: "sso-provider-deletion-apply-session-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	return sessionpg.SSOProviderDeletionAcknowledgementOperation()
}

func (p *providerDeletionSessionAckPhase) transition() kernel.LifecyclePlan {
	if p.settlementVersion != 0 {
		return kernel.LifecyclePlan{EventType: "enterprise_provider.deleted.v1", BeforeVersion: p.settlementVersion, AfterVersion: p.settlementVersion + 1}
	}
	if p.authorizationCache != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_authorization_cache.applied.v1", AfterVersion: 1}
	}
	if p.acknowledgesSSOOIDC() {
		return kernel.LifecyclePlan{EventType: "sso.provider_internal.applied.v1", AfterVersion: 1}
	}
	if p.oidcCredential != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_oidc_credential.retired.v1", AfterVersion: 1}
	}
	if p.scimOrganization != nil {
		return organizationpg.SSOProviderDirectoryExhaustionTransition()
	}
	if p.scimMembershipGrant != nil {
		return p.scimMembershipGrant.scope.Transition()
	}
	if p.scimDirectoryTeam != nil {
		return p.scimDirectoryTeam.scope.Transition()
	}
	if p.scimMembership != nil {
		if p.scimMembership.sourceOnly {
			return organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementTransition(p.scimMembership.scope)
		}
		return p.scimMembership.scope.Transition()
	}
	if p.scimSettlement != nil {
		return p.scimSettlement.scope.Transition()
	}
	if p.scimRetirement != nil {
		return p.scimRetirement.target.Transition()
	}
	if p.authorizationApplication != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_authorization.applied.v1", BeforeVersion: 0, AfterVersion: 1}
	}
	if p.organizationApplication != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_organization.applied.v1", BeforeVersion: 0, AfterVersion: 1}
	}
	if p.orgRoles != nil {
		return p.orgRoles.scope.Transition()
	}
	if p.audit != nil {
		return p.audit.transition()
	}
	if p.cache != nil {
		return kernel.LifecyclePlan{EventType: "sso.provider_session_cache.applied.v1", BeforeVersion: 0, AfterVersion: 1}
	}
	if p.applyReceipt {
		return kernel.LifecyclePlan{EventType: "sso.provider_session_settlement.applied.v1", BeforeVersion: 0, AfterVersion: 1}
	}
	return sessionpg.SSOProviderDeletionAcknowledgementTransition()
}

func (p *providerDeletionSessionAckPhase) profile() string {
	if p.settlementVersion != 0 {
		return "sso/provider-deletion-settlement/v1"
	}
	if p.authorizationCache != nil {
		return "sso/provider-deletion-apply-authorization-cache-ack/v1"
	}
	if p.acknowledgesSSOOIDC() {
		return "sso/provider-deletion-apply-sso-oidc-ack/v1"
	}
	if p.oidcCredential != nil {
		return "sso/provider-deletion-retire-oidc-credential/v1"
	}
	if p.scimOrganization != nil {
		return "sso/provider-deletion-apply-scim-organization-ack/v1"
	}
	if p.scimMembershipGrant != nil {
		return "sso/provider-deletion-retire-scim-membership-grant/v1"
	}
	if p.scimDirectoryTeam != nil {
		return "sso/provider-deletion-retire-scim-directory-team-grant/v1"
	}
	if p.scimMembership != nil {
		if p.scimMembership.sourceOnly {
			return "sso/provider-deletion-retire-scim-membership-source/v1"
		}
		return "sso/provider-deletion-remove-scim-membership/v1"
	}
	if p.scimSettlement != nil {
		return "sso/provider-deletion-scim-connection-settlement/v1"
	}
	if p.scimRetirement != nil {
		return "sso/provider-deletion-retire-scim-connection/v1"
	}
	if p.authorizationApplication != nil {
		return "sso/provider-deletion-apply-authorization-ack/v1"
	}
	if p.organizationApplication != nil {
		return "sso/provider-deletion-apply-organization-ack/v1"
	}
	if p.orgRoles != nil {
		return "sso/provider-deletion-organization-role-retirement/v1"
	}
	if p.audit != nil {
		return p.audit.profile()
	}
	if p.cache != nil {
		return providerDeletionSessionCacheApplyProfile
	}
	if p.applyReceipt {
		return providerDeletionSessionApplyProfile
	}
	return providerDeletionSessionAckProfile
}

func (p *providerDeletionSessionAckPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *providerDeletionSessionAckPhase) subjectType() string {
	if p.settlementVersion != 0 {
		return "sso_provider"
	}
	if p.authorizationCache != nil {
		return "sso_provider_authorization_cache_settlement"
	}
	if p.acknowledgesSSOOIDC() {
		return "sso_provider_internal_settlement"
	}
	if p.oidcCredential != nil {
		return "sso_provider_oidc_credential"
	}
	if p.scimOrganization != nil {
		return "scim_organization_directory_settlement"
	}
	if p.scimMembershipGrant != nil {
		return "directory_membership_grant_retirement"
	}
	if p.scimDirectoryTeam != nil {
		return "directory_team_grant_retirement"
	}
	if p.scimMembership != nil {
		if p.scimMembership.sourceOnly {
			return "directory_membership_source_retirement"
		}
		return "directory_membership_removal"
	}
	if p.scimSettlement != nil {
		return "scim_connection_settlement"
	}
	if p.scimRetirement != nil {
		return "scim_connection"
	}
	if p.authorizationApplication != nil {
		return "sso_provider_authorization_settlement"
	}
	if p.organizationApplication != nil {
		return "sso_provider_organization_settlement"
	}
	if p.orgRoles != nil {
		return "sso_provider_organization_roles"
	}
	if p.audit != nil {
		return "sso_provider_deletion_audit"
	}
	return providerDeletionSessionAckSubject
}

func (p *providerDeletionSessionAckPhase) fields() []identity.FeatureField {
	if p.authorizationCache != nil {
		return p.authorizationCacheFields()
	}
	fields := p.scope.Fields()
	if p.settlementVersion != 0 {
		fields = append(fields, identity.FeatureField{Name: "provider.expected-version",
			Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.settlementVersion}})
	}
	if p.oidcCredential != nil {
		fields = append(fields,
			identity.FeatureField{Name: "provider.oidc-credential-original-rotation", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.oidcCredential.rotation)}},
			identity.FeatureField{Name: "provider.oidc-credential-deletion-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.oidcCredential.event}})
	}
	if p.acknowledgesSSOOIDC() {
		fields = append(fields, identity.FeatureField{Name: "provider.oidc-credential-retirement", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.oidcCredential.retirement)}})
	}
	if p.scimOrganization != nil {
		fields = append([]identity.FeatureField(nil), p.scimOrganization.fields...)
	}
	if p.scimMembershipGrant != nil {
		fields = append([]identity.FeatureField(nil), p.scimMembershipGrant.fields...)
	}
	if p.scimDirectoryTeam != nil {
		fields = append([]identity.FeatureField(nil), p.scimDirectoryTeam.fields...)
	}
	if p.scimMembership != nil {
		fields = append([]identity.FeatureField(nil), p.scimMembership.fields...)
	}
	if p.scimSettlement != nil {
		fields = append([]identity.FeatureField(nil), p.scimSettlement.fields...)
	}
	if p.scimRetirement != nil {
		fields = append([]identity.FeatureField(nil), p.scimRetirement.fields...)
	}
	if p.orgRoles != nil {
		fields = append([]identity.FeatureField(nil), p.orgRoles.fields...)
	}
	if p.authorizationApplication != nil {
		fields = append(fields, p.authorizationApplication.fields()...)
	}
	if p.organizationApplication != nil {
		fields = append(fields, p.organizationApplication.fields()...)
	}
	if p.audit != nil {
		fields = append(p.auditScope().Fields(), p.audit.fields()...)
	}
	if p.cache != nil {
		fields = append(fields, p.cache.fields()...)
	}
	if p.failed == "" {
		return fields
	}
	failedField := "provider.failed-session-ack-command"
	if p.audit != nil {
		failedField = "provider.failed-audit-ack-command"
	}
	if p.settlementVersion != 0 {
		failedField = "provider.failed-deletion-settlement-command"
	} else if p.acknowledgesSSOOIDC() {
		failedField = "provider.failed-sso-oidc-ack-command"
	} else if p.oidcCredential != nil {
		failedField = "provider.failed-oidc-credential-retirement-command"
	} else if p.scimOrganization != nil {
		failedField = "provider.failed-scim-organization-ack-command"
	} else if p.scimMembershipGrant != nil {
		failedField = "provider.failed-scim-membership-grant-retirement-command"
	} else if p.scimDirectoryTeam != nil {
		failedField = "provider.failed-scim-directory-team-retirement-command"
	} else if p.scimMembership != nil && p.scimMembership.sourceOnly {
		failedField = "provider.failed-scim-membership-source-retirement-command"
	} else if p.scimMembership != nil {
		failedField = "provider.failed-scim-membership-removal-command"
	} else if p.scimSettlement != nil {
		failedField = "provider.failed-scim-connection-settlement-command"
	} else if p.scimRetirement != nil {
		failedField = "provider.failed-scim-connection-retirement-command"
	} else if p.authorizationApplication != nil {
		failedField = "provider.failed-authorization-ack-command"
	} else if p.organizationApplication != nil {
		failedField = "provider.failed-organization-ack-command"
	} else if p.orgRoles != nil {
		failedField = "provider.failed-organization-role-retirement-command"
	}
	return append(fields, identity.FeatureField{Name: failedField,
		Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.failed)}})
}

func (p *providerDeletionSessionAckPhase) requestScope(actor identity.UserID) kernel.RequestKeyScope {
	return kernel.RequestKeyScope{TenantID: p.service.authentication.TenantID, ActorID: identity.ActorID(actor),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.registration().Operation.OperationID}
}

func (p *providerDeletionSessionAckPhase) commandBinding(scope kernel.RequestKeyScope, id identity.CommandID) identity.CommandBinding {
	op := p.registration().Operation
	record := string(p.scope.CascadeID)
	if p.settlementVersion != 0 {
		record = p.scope.ProviderID
	}
	if p.scimMembershipGrant != nil {
		record, _ = p.scimMembershipGrant.scope.RecordID()
	}
	if p.scimDirectoryTeam != nil {
		record, _ = p.scimDirectoryTeam.scope.Scope.RecordID()
	}
	if p.scimMembership != nil {
		record = p.scimMembership.scope.RecordID()
	}
	if p.scimSettlement != nil {
		record = p.scimSettlement.scope.RecordID()
	}
	if p.scimRetirement != nil {
		// Feature audit and lifecycle derive their subject from RecordID.
		// Each connection owns its version stream; cascade lineage remains
		// separately bound in the feature fields and prepared target.
		record = string(p.scimRetirement.target.Scope.ProviderConnectionID)
	}
	return identity.CommandBinding{CommandID: id, TenantID: scope.TenantID, UserID: identity.UserID(scope.ActorID), ActorID: scope.ActorID,
		ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: record, CorrelationID: string(id), PolicyID: p.service.config.PolicyID, PolicyVersion: p.service.config.PolicyVersion}
}

func (p *providerDeletionSessionAckPhase) requestContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	actor, err := p.admission.session.Session.Bindings()
	if err != nil || b.Namespace != p.service.config.RequestKeys.Namespace || b.Scope != p.requestScope(actor.UserID) ||
		b.Feature != p.registration() || b.PolicyVersion != p.service.config.PolicyVersion || b.IntentDigest == ([32]byte{}) ||
		b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, sso.ErrForbidden
	}
	var retirementScope *organizationpg.SSOProviderDeletionRoleRetirementScope
	if p.orgRoles != nil {
		retirementScope = &p.orgRoles.scope
	}
	var scimTarget *scimpg.SSOProviderDeletionConnectionRetirementScope
	var scimSource uint64
	if p.scimRetirement != nil {
		scimTarget = &p.scimRetirement.target
		scimSource = p.scimRetirement.sourceVersion
	}
	var scimSettlement *scimpg.SSOProviderConnectionSettlementScope
	var scimEvent string
	if p.scimSettlement != nil {
		scimSettlement = &p.scimSettlement.scope
		scimSource = p.scimSettlement.sourceVersion
		scimEvent = p.scimSettlement.event
	}
	var scimMembership *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope
	if p.scimMembership != nil {
		scimMembership = &p.scimMembership.scope
	}
	var scimDirectoryTeam *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope
	if p.scimDirectoryTeam != nil {
		scimDirectoryTeam = &p.scimDirectoryTeam.scope
	}
	var scimMembershipGrant *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope
	if p.scimMembershipGrant != nil {
		scimMembershipGrant = &p.scimMembershipGrant.scope
	}
	var oidcCredential string
	if p.oidcCredential != nil {
		oidcCredential = string(p.oidcCredential.rotation) + "\x00" + p.oidcCredential.event
	}
	if p.acknowledgesSSOOIDC() {
		oidcCredential += "\x00" + string(p.oidcCredential.retirement)
	}
	var authorizationCache string
	if p.authorizationCache != nil {
		authorizationCache = p.authorizationCache.identity()
	}
	wire, err := json.Marshal(struct {
		Namespace           string
		Actor               kernel.RequestKeyScope
		Admission           kernel.RequestKeyAdmission
		Feature             kernel.FeatureRegistration
		Policy              uint64
		Intent              [32]byte
		Target              sessionpg.SSOProviderDeletionAcknowledgementScope
		PolicyID            string
		OrgRoles            *organizationpg.SSOProviderDeletionRoleRetirementScope                     `json:",omitempty"`
		SCIMTarget          *scimpg.SSOProviderDeletionConnectionRetirementScope                       `json:",omitempty"`
		SCIMSource          uint64                                                                     `json:",omitempty"`
		SCIMSettlement      *scimpg.SSOProviderConnectionSettlementScope                               `json:",omitempty"`
		SCIMEvent           string                                                                     `json:",omitempty"`
		SCIMMembership      *organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope         `json:",omitempty"`
		SCIMDirectoryTeam   *organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope       `json:",omitempty"`
		SCIMMembershipGrant *organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope `json:",omitempty"`
		OIDCCredential      string                                                                     `json:",omitempty"`
		AuthorizationCache  string                                                                     `json:",omitempty"`
		SettlementVersion   uint64                                                                     `json:",omitempty"`
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest, p.scope, p.service.config.PolicyID, retirementScope, scimTarget, scimSource, scimSettlement, scimEvent, scimMembership, scimDirectoryTeam, scimMembershipGrant, oidcCredential, authorizationCache, p.settlementVersion})
	if err != nil {
		return envelope.Context{}, sso.ErrUnavailable
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"owner": p.profile(), "binding": hex.EncodeToString(digest[:])})
}

func (p *providerDeletionSessionAckPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding,
	intent identity.RequestIntent,
) ([]byte, error) {
	want, err := identity.NewRequestIntent(p.fields())
	got, ok := intent.Fields()
	wantFields, _ := want.Fields()
	if err != nil || !ok || !reflect.DeepEqual(got, wantFields) {
		return nil, sso.ErrForbidden
	}
	aad, err := p.requestContext(b)
	if err != nil {
		return nil, err
	}
	plain := []byte(p.profile() + "\x00" + string(p.failed))
	defer clear(plain)
	sealed, err := p.service.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{
		Plaintext: plain, KeyReference: p.service.config.KeyReference, Context: aad})
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	return sealed.MarshalBinary()
}

func (p *providerDeletionSessionAckPhase) openRequest(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandID, error) {
	aad, err := p.requestContext(b)
	header := p.profile() + "\x00"
	if err != nil || len(wire) == 0 || len(wire) > len(header)+22+providerEnvelopeOverheadMaximumBytes {
		return "", sso.ErrForbidden
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return "", sso.ErrForbidden
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || !bytes.HasPrefix(plain, []byte(header)) || len(plain) != len(header) && len(plain) != len(header)+22 {
		return "", sso.ErrForbidden
	}
	failed := identity.CommandID(plain[len(header):])
	if _, err := identity.ParseCommandID(string(failed)); failed != "" && (err != nil || failed == b.Admission.CommandID) {
		return "", sso.ErrForbidden
	}
	return failed, nil
}

func (p *providerDeletionSessionAckPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	failed, err := p.openRequest(ctx, b, wire)
	if err != nil || failed != p.failed {
		return identity.CommandBinding{}, sso.ErrForbidden
	}
	return p.commandBinding(b.Scope, b.Admission.CommandID), nil
}

func (p *providerDeletionSessionAckPhase) validatePredecessor(ctx context.Context, c *kernel.Coordinator, scope kernel.RequestKeyScope,
	reader authorization.DecisionContext,
) error {
	if p.failed == "" {
		return nil
	}
	prior := p.commandBinding(scope, p.failed)
	query := providerRecovery(prior)
	prepared, wire, err := c.QueryRequestPreparation(ctx, query, reader, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return providerError(ctx, err)
	}
	if _, err := p.openRequest(ctx, prepared, wire); err != nil || p.commandBinding(prepared.Scope, prepared.Admission.CommandID) != prior {
		return sso.ErrForbidden
	}
	state, err := c.QueryCommand(ctx, query, reader)
	op := p.registration().Operation
	if state.Validate() != nil || state.Binding != prior || state.Feature == nil || *state.Feature != op || state.Outcome != identity.CommitOutcomeNotCommitted {
		if err != nil {
			return providerError(ctx, err)
		}
		return sso.ErrConflict
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) execute(ctx context.Context) (identity.CommandResult, error) {
	var zero identity.CommandResult
	s := p.service
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.directory, auditing, lifecycle, p})
	if err != nil {
		return zero, providerError(ctx, err)
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	op := p.registration().Operation
	reader := s.kernelDecisionFor(actor.UserID, "identity.user", string(actor.UserID), op.OperationID)
	scope := p.requestScope(actor.UserID)
	if err := p.validatePredecessor(ctx, c, scope, reader); err != nil {
		return zero, err
	}
	intent, err := identity.NewRequestIntent(p.fields())
	if err != nil {
		return zero, providerError(ctx, err)
	}
	selector := []byte(p.profile() + "\x00" + string(p.scope.CascadeID) + "\x00" +
		strconv.FormatUint(p.scope.Generation, 10) + "\x00" + string(p.failed))
	if p.settlementVersion != 0 {
		selector = append(selector, 0)
		selector = strconv.AppendUint(selector, p.settlementVersion, 10)
		selector = append(selector, 0)
		selector = append(selector, p.scope.OrganizationID...)
		selector = append(selector, 0)
		selector = append(selector, p.scope.ProviderID...)
	}
	if p.authorizationCache != nil {
		selector = append(append(selector, 0), p.authorizationCache.identity()...)
	}
	if p.oidcCredential != nil {
		selector = append(append(selector, 0), p.oidcCredential.rotation...)
	}
	if p.acknowledgesSSOOIDC() {
		selector = append(append(selector, 0), p.oidcCredential.retirement...)
	}
	if p.orgRoles != nil {
		selector = append(selector, 0)
		selector = strconv.AppendUint(selector, p.orgRoles.scope.ExpectedRevision, 10)
	}
	if p.scimRetirement != nil {
		selector = p.scimRetirement.appendSelector(selector)
	}
	if p.scimMembership != nil {
		selector = p.scimMembership.appendSelector(selector)
	}
	if p.scimDirectoryTeam != nil {
		selector = p.scimDirectoryTeam.appendSelector(selector)
	}
	if p.scimMembershipGrant != nil {
		selector = p.scimMembershipGrant.appendSelector(selector)
	}
	if p.scimSettlement != nil {
		selector = append(selector, 0)
		selector = strconv.AppendUint(selector, p.scimSettlement.scope.ExpectedRevision, 10)
	}
	digest := sha256.Sum256(selector)
	key, err := identity.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(digest[:])))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	caller := s.kernelDecisionFor(actor.UserID, "identity.request-admission", op.OperationID, op.OperationID)
	var selected kernel.RequestKeyPreparationBinding
	var wire []byte
	if p.resume != "" {
		selected, wire, err = c.QueryRequestPreparation(ctx, providerRecovery(p.commandBinding(scope, p.resume)), reader, p.registration(), p)
	} else {
		selected, wire, err = c.ResolvePreparedRequestKey(ctx, scope, key, intent, caller, p.registration(), p)
	}
	defer clear(wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.binding, err = p.RestoreRequestKey(ctx, selected, wire)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if p.resume != "" && p.binding.CommandID != p.resume {
		return zero, sso.ErrForbidden
	}
	query := providerRecovery(p.binding)
	observation, observeErr := c.ObserveCommandAdmission(ctx, query, reader)
	var result identity.CommandResult
	if observation.Absent {
		if observeErr != nil {
			return zero, providerError(ctx, observeErr)
		}
		if p.resume != "" {
			return zero, sso.ErrConflict
		}
		if p.settlementVersion != 0 {
			if err := p.captureProviderDeletionSettlementProjections(); err != nil {
				return zero, providerError(ctx, err)
			}
		}
		original, err := sessionpg.OriginalSessionFields(p.admission.session.Session)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op,
			Fields: append(p.fields(), original...)}, s.authentication.Bearer)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		plan, err := p.plan(registry)
		if err != nil {
			return zero, providerError(ctx, err)
		}
		result, _, err = executeProviderFeatureCommand(ctx, c, p.binding, p.command, plan)
		if err != nil {
			observeErr = err
		}
	} else {
		if observation.Validate() != nil {
			if observeErr == nil {
				observeErr = identity.UnavailableError{}
			}
			return zero, providerError(ctx, observeErr)
		}
		result, observeErr = c.RecoverFeatureCommand(ctx, query, reader)
	}
	matches := result.Validate() == nil && result.Binding == p.binding && result.Feature != nil && result.Feature.Operation == op
	if matches && result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if matches && result.Outcome == identity.CommitOutcomeNotCommitted && ctx.Err() == nil {
		notCommitted := identity.NotCommittedError{CommandID: p.binding.CommandID}
		if p.scimOrganization != nil && observeErr != nil {
			// Preserve the current attempt's redacted reason as well as the
			// durable retry identity. Recovery need not reproduce that reason.
			return result, errors.Join(notCommitted, providerError(ctx, observeErr))
		}
		return result, notCommitted
	}
	if observeErr != nil {
		return result, providerError(ctx, observeErr)
	}
	transition := p.transition()
	if !matches || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != transition.BeforeVersion ||
		result.Feature.AfterVersion != transition.AfterVersion {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, nil
}

func (p *providerDeletionSessionAckPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, registration, transition := p.binding, p.registration(), p.transition()
	subject := p.subjectType()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.admission.verified, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject,
			"aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10),
			"aggregate.after_version": strconv.FormatUint(transition.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, subject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &registration, SubjectType: subject,
		Lifecycle: &transition, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}}, nil
}

func (p *providerDeletionSessionAckPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	f, ok := c.Feature()
	if !ok || c != p.command || f.Binding != p.binding || f.Operation != p.registration().Operation ||
		plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != p.subjectType() ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.transition() || len(plan.Audits) != 1 ||
		plan.Audits[0].EventType != p.binding.OperationID || !plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" ||
		plan.Capability != nil || plan.CapabilityIssuance != nil || plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.OTP != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || registration != p.registration() || transition != p.transition() {
		return identity.ForbiddenError{}
	}
	if p.scimOrganization != nil {
		return p.checkSCIMOrganizationApplication(ctx, w, c)
	}
	if p.scimMembershipGrant != nil {
		return p.checkSCIMMembershipGrantRetirement(ctx, w, c)
	}
	if p.scimDirectoryTeam != nil {
		return p.checkSCIMDirectoryTeamRetirement(ctx, w, c)
	}
	if p.scimMembership != nil {
		return p.checkSCIMMembershipWithdrawal(ctx, w, c)
	}
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, b, true); err != nil {
		return err
	}
	if p.settlementVersion != 0 {
		return p.checkProviderDeletionSettlement(ctx, w)
	}
	if p.authorizationCache != nil {
		return p.checkAuthorizationCacheAcknowledgement(ctx, w)
	}
	if p.acknowledgesSSOOIDC() {
		return p.checkSSOOIDCAcknowledgement(ctx, w)
	}
	if p.oidcCredential != nil {
		return p.checkOIDCCredentialRetirement(ctx, w)
	}
	if p.scimSettlement != nil {
		if err := p.requireSCIMSettlementConsumer(ctx, w); err != nil || p.scimSettlement.progress.Revision == 0 {
			return err
		}
		return p.service.deletionSCIM.RequireSSOProviderConnectionSettlement(ctx, w, p, c, p.scimSettlement.scope, p.admission.organization, p.scimSettlement.progress)
	}
	if p.scimRetirement == nil {
		return nil
	}
	if err := p.requireSCIMRetirementSource(ctx, w); err != nil {
		return err
	}
	if !p.scimRetirement.applied {
		return nil
	}
	return p.service.deletionSCIM.RequireSSOProviderConnectionRetirement(ctx, w, p, c, p.scimRetirement.target, p.admission.organization)
}

func (p *providerDeletionSessionAckPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.settlementVersion != 0 {
		if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, p.binding, true); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.applyProviderDeletionSettlement(ctx, w, c)
	}
	if p.authorizationCache != nil {
		if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, p.binding, true); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.applyAuthorizationCacheAcknowledgement(ctx, w)
	}
	if p.oidcCredential != nil {
		if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, p.binding, true); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if p.acknowledgesSSOOIDC() {
			return p.applySSOOIDCAcknowledgement(ctx, w)
		}
		return p.applyOIDCCredentialRetirement(ctx, w)
	}
	if p.scimOrganization != nil {
		return p.applySCIMOrganization(ctx, w, c)
	}
	if p.scimMembershipGrant != nil {
		return p.applySCIMMembershipGrantRetirement(ctx, w, c)
	}
	if p.scimDirectoryTeam != nil {
		return p.applySCIMDirectoryTeamRetirement(ctx, w, c)
	}
	if p.scimMembership != nil {
		return p.applySCIMMembershipWithdrawal(ctx, w, c)
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.scimRetirement != nil {
		return p.applySCIMRetirement(ctx, w, c)
	}
	if p.scimSettlement != nil {
		return p.applySCIMSettlement(ctx, w, c)
	}
	if p.cache != nil {
		return p.applyCacheReceipt(ctx, w)
	}
	if p.audit != nil {
		return p.writeProviderDeletionAudit(ctx, w, c)
	}
	if p.authorizationApplication != nil {
		return p.applyAuthorizationReceipt(ctx, w, c)
	}
	if p.organizationApplication != nil {
		return p.applyOrganizationReceipt(ctx, w, c)
	}
	if p.orgRoles != nil {
		return p.retireProviderOrganizationRoleLinks(ctx, w, c)
	}
	evidence, err := p.service.lockProviderDeletionSessionAcknowledgementEvidence(ctx, w, sso.ProviderID(p.scope.ProviderID), p.raw, p.scope.Generation, p.applyReceipt)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	keys := p.service.deletionSessionAck
	if p.applyReceipt {
		return p.applySessionReceipt(ctx, w, c, evidence, keys.Keys)
	}
	return p.store.ApplySSOProviderDeletionAcknowledgement(ctx, w, p, c, p.scope, sessionpg.SSOProviderDeletionAcknowledgementEvidence{
		EventID: evidence.EventID, EventSchemaMajor: evidence.EventSchemaMajor, EventSchemaMinor: evidence.EventSchemaMinor,
		ContractVersion: p.service.deletion.ConsumerContracts["identity/session"].Version, SPRevision: evidence.SPRevision, IDPRevision: evidence.IDPRevision,
	}, keys.CurrentKeyVersion, keys.Keys[keys.CurrentKeyVersion])
}

func (p *providerDeletionSessionAckPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if b, _, _, err := w.FeatureScope(p); err != nil || b != p.binding {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if p.settlementVersion != 0 {
		// Only the original atomic native journal can witness this command's
		// commit. A terminal aggregate could belong to another attempt.
		return kernel.RecoveryUnknown, nil
	}
	if p.authorizationCache != nil {
		// A cache floor is not a commit result. The original native journal
		// alone can recover the application, before signed-row disclosure.
		return kernel.RecoveryUnknown, nil
	}
	if p.oidcCredential != nil {
		// Missing custody cannot attribute completion to this command. The
		// original durable native journal alone can prove a committed result.
		return kernel.RecoveryUnknown, nil
	}
	if p.scimOrganization != nil {
		return p.recoverSCIMOrganizationApplication(ctx, w)
	}
	if p.scimMembershipGrant != nil {
		// A current inactive source cannot identify the original operator's
		// commit. Only the original atomic native journal resolves it.
		return kernel.RecoveryUnknown, nil
	}
	if p.scimDirectoryTeam != nil {
		// Only the original atomic native journal can resolve this command;
		// the current inactive grant could belong to a different operator.
		return kernel.RecoveryUnknown, nil
	}
	if p.scimSettlement != nil {
		return p.service.deletionSCIM.RecoverSSOProviderConnectionSettlement(ctx, w, p, p.scimSettlement.scope)
	}
	if p.scimRetirement != nil {
		// The atomically committed native journal is the only positive
		// original result. Current connection state cannot resolve an
		// unfinished journal, including after another operator retired it.
		return kernel.RecoveryUnknown, nil
	}
	if p.scimMembership != nil {
		// Current member/SCIM state cannot prove an original commit. Only the
		// atomically committed coordinator journal supplies that result.
		return kernel.RecoveryUnknown, nil
	}
	if p.cache != nil {
		return p.recoverCacheReceipt(ctx, w)
	}
	if p.audit != nil {
		return p.recoverProviderDeletionAudit(ctx, w)
	}
	if p.authorizationApplication != nil {
		return p.recoverAuthorizationReceipt(ctx, w)
	}
	if p.organizationApplication != nil {
		return p.recoverOrganizationReceipt(ctx, w)
	}
	if p.orgRoles != nil {
		return p.service.config.Organizations.RecoverSSOProviderRoleRetirementReceipt(ctx, w, p, p.orgRoles.scope)
	}
	if p.applyReceipt {
		return p.recoverSessionReceiptApplication(ctx, w)
	}
	return p.store.RecoverSSOProviderDeletionAcknowledgement(ctx, w, p, p.scope, p.service.deletionSessionAck.Keys)
}
