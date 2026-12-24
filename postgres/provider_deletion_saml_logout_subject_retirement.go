package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// RetireSAMLLogoutSubject clears the sensitive subject custody of one original
// SAML-initiated session after its exact local logout and provider deletion
// have committed. It requires current provider deletion authority, the
// exact retained native local logout receipt on the same primary, and both
// retirement migration steps. It neither calls the provider nor acknowledges
// cleanup.
// Exact repeats keep the original redacted correlation and have no new effect.
func (s *ProviderService) RetireSAMLLogoutSubject(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, issuance, localLogout identity.CommandID,
) error {
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(issuance)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(localLogout)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	if issuance == localLogout {
		return sso.ErrForbidden
	}
	// These parsers guarantee canonical nonzero 16-byte identities.
	encoding := base64.RawURLEncoding.Strict()
	rawIssuance, _ := encoding.DecodeString(string(issuance))
	rawLogout, _ := encoding.DecodeString(string(localLogout))
	rawCascade, _ := encoding.DecodeString(string(cascade))

	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	prepared, alreadyRetired, err := s.prepareSAMLLogoutSubjectRetirement(ctx, provider, rawCascade, rawIssuance, rawLogout, localLogout)
	if err != nil || alreadyRetired {
		return providerError(ctx, err)
	}
	phase := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: rawCascade, prepared: prepared}
	return providerError(ctx, phase.execute(ctx, cascade, issuance))
}

type samlLogoutSubjectRetirement struct {
	issuance, logoutBytes []byte
	revocation            kernel.SSOSAMLLogoutSubjectRevocation
}

const prepareSAMLLogoutSubjectRetirementSQL = `SELECT s.user_id::text,s.session_id,sha256(s.subject_envelope),
 s.retired_at,s.retirement_command_id,s.retirement_cascade_id,s.local_logout_command_id
 FROM sso_providers.saml_logout_subjects s
 JOIN sso_providers.providers p ON p.tenant_id=s.tenant_id AND p.organization_id=s.organization_id AND p.provider_id=s.provider_id
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND s.issuance_command_id=$5
 AND NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareSAMLLogoutSubjectRetirement(ctx context.Context, provider sso.ProviderID,
	cascade, issuance, logoutBytes []byte, localLogout identity.CommandID,
) (providerCustodyRetirement, bool, error) {
	var out providerCustodyRetirement
	retirement := samlLogoutSubjectRetirement{issuance: issuance, logoutBytes: logoutBytes,
		revocation: kernel.SSOSAMLLogoutSubjectRevocation{CommandID: localLogout}}
	var digest, retiredCommand, retiredCascade, originalLogout []byte
	var retiredAt *time.Time
	tenant := s.authentication.TenantID
	err := s.pool.Raw().QueryRow(ctx, prepareSAMLLogoutSubjectRetirementSQL,
		string(tenant), s.updateOrganization, string(provider), cascade, issuance).
		Scan(&retirement.revocation.UserID, &retirement.revocation.SessionID, &digest, &retiredAt, &retiredCommand, &retiredCascade, &originalLogout)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, identity.ForbiddenError{}
	}
	if err != nil {
		return out, false, err
	}
	if retiredAt != nil {
		if !bytes.Equal(retiredCascade, cascade) || !bytes.Equal(originalLogout, logoutBytes) {
			return out, false, identity.ForbiddenError{}
		}
		_, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(retiredCommand))
		if err != nil || digest != nil {
			return out, false, identity.UnavailableError{}
		}
		return out, true, nil
	}
	if len(digest) != 32 || retiredCommand != nil || retiredCascade != nil || originalLogout != nil ||
		retirement.revocation.UserID == "" || !providerID(retirement.revocation.SessionID) {
		return out, false, identity.UnavailableError{}
	}
	return providerCustodyRetirement{basis: providerRetirementSAMLLogoutSubject, protocol: providerProtocolSAML,
		originalDigest: [32]byte(digest), logoutSubject: &retirement}, false, nil
}

// The original local logout receipt is immutable. Work locks both deletion
// authorities and compares the same immutable anchor and original envelope.
const retireSAMLLogoutSubjectSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.provider_id FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ) UPDATE sso_providers.saml_logout_subjects s
 SET retired_at=clock_timestamp(),retirement_command_id=$9,retirement_cascade_id=$4,local_logout_command_id=$10,
 match_key_version=NULL,subject_digest=NULL,session_index_digest=NULL,subject_envelope=NULL
 FROM deleted WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=deleted.provider_id AND s.issuance_command_id=$5
 AND s.user_id=$6 AND s.session_id=$7 AND s.retired_at IS NULL AND sha256(s.subject_envelope)=$8`

func (p *providerCustodyRetirementPhase) applySAMLLogoutSubjectRetirement(ctx context.Context, w kernel.Work, current identity.Command) (identity.FeatureReceipt, error) {
	subject := p.prepared.logoutSubject
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(command) != 16 || subject == nil || p.prepared.originalDigest == ([32]byte{}) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := w.RequireSSOSAMLLogoutSubjectLocalRevocation(ctx, p, current, subject.revocation); err != nil {
		return identity.FeatureReceipt{}, err
	}
	count, err := w.Exec(ctx, retireSAMLLogoutSubjectSQL, string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		subject.issuance, string(subject.revocation.UserID), subject.revocation.SessionID, p.prepared.originalDigest[:], command, subject.logoutBytes)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

func (b providerCustodyRetirementBasis) logoutSubject() bool {
	return b == providerRetirementSAMLLogoutSubject || b == providerRetirementSAMLLogoutSubjectRevoked ||
		b == providerRetirementSAMLLogoutSubjectExpired
}

// RetireRevokedSAMLLogoutSubject clears the subject custody of one original
// SAML session after provider deletion when the session owner proves, inside
// the retirement Work, that the session is durably revoked, whatever revoked
// it. It needs current deletion authority, both hold fences, the subject
// retirement and retirement basis migrations, and the final-revocation
// trigger of the configured session schema. An active or missing session is
// refused; a missing one becomes retirable by expiry.
func (s *ProviderService) RetireRevokedSAMLLogoutSubject(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, issuance identity.CommandID) error {
	return s.retireSAMLLogoutSubjectBySessionEnd(ctx, provider, cascade, issuance, providerRetirementSAMLLogoutSubjectRevoked)
}

// RetireExpiredSAMLLogoutSubject clears the subject custody of one original
// SAML session after provider deletion once the session's absolute expiry
// has passed on the database clock; an expired session can no longer
// authenticate. It has the same authority, hold and migration rules as
// RetireRevokedSAMLLogoutSubject.
func (s *ProviderService) RetireExpiredSAMLLogoutSubject(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, issuance identity.CommandID) error {
	return s.retireSAMLLogoutSubjectBySessionEnd(ctx, provider, cascade, issuance, providerRetirementSAMLLogoutSubjectExpired)
}

func (s *ProviderService) retireSAMLLogoutSubjectBySessionEnd(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	issuance identity.CommandID, basis providerCustodyRetirementBasis,
) error {
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(issuance)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	encoding := base64.RawURLEncoding.Strict()
	rawIssuance, _ := encoding.DecodeString(string(issuance))
	rawCascade, _ := encoding.DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	prepared, alreadyRetired, err := s.prepareSAMLLogoutSubjectSessionEnd(ctx, provider, rawCascade, rawIssuance, basis)
	if err != nil || alreadyRetired {
		return providerError(ctx, err)
	}
	phase := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: rawCascade, prepared: prepared}
	return providerError(ctx, phase.execute(ctx, cascade, issuance))
}

const prepareSAMLLogoutSubjectSessionEndSQL = `SELECT s.user_id::text,s.session_id,sha256(s.subject_envelope),
 s.retired_at,s.retirement_command_id,s.retirement_cascade_id,s.retirement_basis,s.expires_at<clock_timestamp()
 FROM sso_providers.saml_logout_subjects s
 JOIN sso_providers.providers p ON p.tenant_id=s.tenant_id AND p.organization_id=s.organization_id AND p.provider_id=s.provider_id
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND s.issuance_command_id=$5
 AND NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareSAMLLogoutSubjectSessionEnd(ctx context.Context, provider sso.ProviderID,
	cascade, issuance []byte, basis providerCustodyRetirementBasis,
) (providerCustodyRetirement, bool, error) {
	var out providerCustodyRetirement
	retirement := samlLogoutSubjectRetirement{issuance: issuance}
	var digest, retiredCommand, retiredCascade []byte
	var retiredAt *time.Time
	var retiredBasis *string
	var expired bool
	err := s.pool.Raw().QueryRow(ctx, prepareSAMLLogoutSubjectSessionEndSQL,
		string(s.authentication.TenantID), s.updateOrganization, string(provider), cascade, issuance).
		Scan(&retirement.revocation.UserID, &retirement.revocation.SessionID, &digest, &retiredAt, &retiredCommand, &retiredCascade, &retiredBasis, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, identity.ForbiddenError{}
	}
	if err != nil {
		return out, false, err
	}
	want := "revoked"
	if basis == providerRetirementSAMLLogoutSubjectExpired {
		want = "expired"
	}
	if retiredAt != nil {
		if !bytes.Equal(retiredCascade, cascade) || retiredBasis == nil || *retiredBasis != want {
			return out, false, identity.ForbiddenError{}
		}
		if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(retiredCommand)); err != nil || digest != nil {
			return out, false, identity.UnavailableError{}
		}
		return out, true, nil
	}
	if basis == providerRetirementSAMLLogoutSubjectExpired && !expired {
		return out, false, identity.ForbiddenError{}
	}
	if len(digest) != 32 || retiredCommand != nil || retiredCascade != nil || retiredBasis != nil ||
		retirement.revocation.UserID == "" || !providerID(retirement.revocation.SessionID) {
		return out, false, identity.UnavailableError{}
	}
	return providerCustodyRetirement{basis: basis, protocol: providerProtocolSAML,
		originalDigest: [32]byte(digest), logoutSubject: &retirement}, false, nil
}

// Both holds are locked through commit. The revoked basis proves the session
// revoked through the session owner in this Work; the expired basis proves
// expiry on the database clock in the write itself.
const retireSAMLLogoutSubjectSessionEndSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.provider_id FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ) UPDATE sso_providers.saml_logout_subjects s
 SET retired_at=clock_timestamp(),retirement_command_id=$9,retirement_cascade_id=$4,retirement_basis=$10,
 match_key_version=NULL,subject_digest=NULL,session_index_digest=NULL,subject_envelope=NULL
 FROM deleted WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=deleted.provider_id AND s.issuance_command_id=$5
 AND s.user_id=$6 AND s.session_id=$7 AND s.retired_at IS NULL AND sha256(s.subject_envelope)=$8
 AND ($10<>'expired' OR s.expires_at<clock_timestamp())`

func (p *providerCustodyRetirementPhase) applySAMLLogoutSubjectSessionEndRetirement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	subject := p.prepared.logoutSubject
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(command) != 16 || subject == nil || p.prepared.originalDigest == ([32]byte{}) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	basis := "expired"
	if p.prepared.basis == providerRetirementSAMLLogoutSubjectRevoked {
		basis = "revoked"
		// The proof is final only while the session owner's trigger stands.
		var final bool
		if err := (workRows{w}).scanRow(ctx, ssoSessionRevocationFinalSQL, []any{p.service.config.Session.Schema}, &final); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if !final {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		sessions, err := sessionpg.NewRepository(p.service.pool, p.service.config.Session)
		if err != nil {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		if err := sessions.RequireSessionRevoked(ctx, w, p, p.binding.TenantID, subject.revocation.UserID, subject.revocation.SessionID); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	count, err := w.Exec(ctx, retireSAMLLogoutSubjectSessionEndSQL, string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		subject.issuance, string(subject.revocation.UserID), subject.revocation.SessionID, p.prepared.originalDigest[:], command, basis)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}
