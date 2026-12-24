package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

//sumtype:decl
type providerCredentialIngress interface {
	Context() sso.CredentialReferenceContext
	EncryptedEnvelope() envelope.Envelope
	ValidateAt(time.Time) error
	encryptionContext() (envelope.Context, error)
	metadataRefresh() bool
	providerCredentialIngress()
}

type credentialIngress struct {
	sso.EncryptedCredentialReference
}

func (credentialIngress) providerCredentialIngress() {}
func (credentialIngress) metadataRefresh() bool      { return false }
func (r credentialIngress) encryptionContext() (envelope.Context, error) {
	return r.Context().EncryptionContext()
}

type metadataIngress struct{ sso.SAMLIDPMetadataReference }

func (metadataIngress) providerCredentialIngress() {}
func (metadataIngress) metadataRefresh() bool      { return true }
func (r metadataIngress) encryptionContext() (envelope.Context, error) {
	return r.Context().MetadataEncryptionContext()
}

func (p *ProviderCredentialsContributor) credentialIngress() providerCredentialIngress {
	if p.ingress != nil {
		return p.ingress
	}
	return credentialIngress{p.request.CredentialReference}
}

func (p *ProviderCredentialsContributor) refreshesSAMLMetadata() bool {
	return p != nil && p.credentialIngress().metadataRefresh()
}

func (p *ProviderCredentialsContributor) updatesSAMLIDPTrust() bool {
	return p.replacesSAMLIDPPins() || p.refreshesSAMLMetadata()
}

// SAMLMetadataRefreshApproval is deployment-owned independent approval for one
// exact document and current provider version in the organization-bound service.
// Never construct it from request data or by hashing a newly downloaded document.
// A successor refresh needs fresh independent approval; this is not fetch policy.
type SAMLMetadataRefreshApproval struct {
	ProviderID      string
	ProviderVersion uint64
	SHA256          [32]byte
}

const refreshProviderSAMLMetadataSQL = `UPDATE sso_providers.providers SET metadata_version=$4::numeric,metadata_configuration_envelope=$5,metadata_mapping_version=$6::numeric,enablement_proof=$8 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND metadata_version=$7::numeric AND enabled`

const liveSAMLRefreshLoginSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND provider_version=$4::numeric AND completed_at IS NULL AND expires_at>statement_timestamp())`
const liveSAMLRefreshIDPConfirmationSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.saml_idp_confirmations WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND completed_at IS NULL AND expires_at>statement_timestamp())`
const preflightSAMLRefreshProviderSQL = `SELECT metadata_version::text,enabled FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`

// SAMLMetadataRefreshBusyError is a known refusal before request-key admission.
// No mapping or command was admitted by this invocation. The original request
// may be resubmitted through the same owner after its predecessor flow finishes;
// concurrent original callers still require that owner's outcome recovery.
// A post-mapping race
// never returns this error; it uses the existing unknown/recovery contract.
type SAMLMetadataRefreshBusyError struct{}

func (SAMLMetadataRefreshBusyError) Error() string {
	return "sso: metadata refresh has live sign-in custody"
}
func (SAMLMetadataRefreshBusyError) Unwrap() error { return sso.ErrConflict }

type samlRefreshBooleanQuery func(string, *bool, ...any) error

func hasLiveSAMLRefreshCustody(read samlRefreshBooleanQuery, binding sso.CredentialReferenceContext) (bool, error) {
	var live, hasIDPStorage bool
	if err := read(liveSAMLRefreshLoginSQL, &live, binding.TenantID, binding.OrganizationID, binding.ProviderID, strconv.FormatUint(binding.ProviderVersion, 10)); err != nil {
		return false, err
	}
	if live {
		return true, nil
	}
	// IdP confirmation is an optional installed module, not an SP prerequisite.
	// If its table is present, failure to inspect it is never an empty result.
	if err := read(`SELECT pg_catalog.to_regclass('sso_providers.saml_idp_confirmations') IS NOT NULL`, &hasIDPStorage); err != nil {
		return false, err
	}
	if hasIDPStorage {
		if err := read(liveSAMLRefreshIDPConfirmationSQL, &live, binding.TenantID, binding.OrganizationID, binding.ProviderID); err != nil {
			return false, err
		}
	}
	return live, nil
}

// This read-only early refusal is not acceptance authority. The Work fence
// below remains mandatory because a new start can race this observation.
func (s *ProviderCredentialsService) preflightSAMLMetadataRefresh(ctx context.Context, binding sso.CredentialReferenceContext) error {
	var version string
	var enabled bool
	if err := s.base.pool.Raw().QueryRow(ctx, preflightSAMLRefreshProviderSQL, binding.TenantID, binding.OrganizationID, binding.ProviderID).Scan(&version, &enabled); err != nil {
		return providerError(ctx, err)
	}
	if !enabled || version != strconv.FormatUint(binding.ProviderVersion, 10) {
		return sso.ErrConflict
	}
	read := func(query string, dest *bool, args ...any) error {
		return s.base.pool.Raw().QueryRow(ctx, query, args...).Scan(dest)
	}
	live, err := hasLiveSAMLRefreshCustody(read, binding)
	if err != nil {
		return providerError(ctx, err)
	}
	if live {
		return SAMLMetadataRefreshBusyError{}
	}
	return nil
}

// The caller holds the authoritative provider FOR UPDATE lock. SP starts and
// IdP arrivals/confirmations take FOR SHARE on that exact provider before
// persisting custody. Query only after acquiring the lock: a new admission
// cannot appear between this check and the metadata transition. Refusal leaves
// enabled state and original callback authority intact; no disposition is made.
func (p *ProviderCredentialsContributor) requireNoLiveSAMLRefreshCustody(ctx context.Context, w kernel.Work) error {
	binding := p.credentialIngress().Context()
	read := func(query string, dest *bool, args ...any) error {
		rows, err := w.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			return sso.ErrUnavailable
		}
		if err := rows.Scan(dest); err != nil {
			return err
		}
		if rows.Next() || rows.Err() != nil {
			return sso.ErrUnavailable
		}
		return nil
	}
	live, err := hasLiveSAMLRefreshCustody(read, binding)
	if err != nil {
		return err
	}
	if live {
		return identity.ConflictError{}
	}
	return nil
}

// ProviderSAMLMetadataRefreshRequest carries the original command and encrypted
// document custody. Approval is selected separately in trusted composition.
// Retries retain all fields; the existing native owner supplies reconciliation.
type ProviderSAMLMetadataRefreshRequest struct {
	CommandID         identity.CommandID
	ProviderID        string
	ExpectedVersion   uint64
	MetadataReference sso.SAMLIDPMetadataReference
}

func (ProviderSAMLMetadataRefreshRequest) Format(w fmt.State, _ rune) {
	_, _ = fmt.Fprint(w, "sso.postgres.ProviderSAMLMetadataRefreshRequest(redacted)")
}
func (ProviderSAMLMetadataRefreshRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderSAMLMetadataRefreshRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithSAMLMetadataRefresh selects one independently approved document on a copy
// of the organization-bound credential service. The original generic service is
// unchanged. This configures approval, not current authorization or activation.
// The provider must already be enabled; its exact existing proof is preserved.
// An enabled-credential-cutover copy cannot also select refresh.
func (s *ProviderCredentialsService) WithSAMLMetadataRefresh(approval SAMLMetadataRefreshApproval) (*ProviderCredentialsService, error) {
	if s == nil || s.base == nil || s.base.samlValidator == nil || s.base.samlOrigin == "" || s.browserKey || s.enabledCutover || !providerID(approval.ProviderID) || approval.ProviderVersion == 0 || approval.ProviderVersion == math.MaxUint64 || approval.SHA256 == [32]byte{} {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.metadataApproval = &approval
	return &selected, nil
}

// ProviderSAMLMetadataRefresh selects current enabled-provider overlap refresh
// through the existing credential participant. It never enables a provider.
// It retains the SP signer generation and exact domain-proof bytes/freshness,
// and atomically advances provider metadata with audit/outbox and recovery.
// Active means committed installation, not renewed domain or sign-in authority.
// Unknown outcomes require the original request and independent approval.
func (s *ProviderCredentialsService) ProviderSAMLMetadataRefresh(ctx context.Context, r ProviderSAMLMetadataRefreshRequest) (sso.ProviderCredentialsRotateResult, error) {
	out, err := s.providerSAMLMetadataRefreshNative(ctx, r)
	return out, sso.ProviderCredentialsRotateV1Error(err)
}

// providerSAMLMetadataRefreshNative is ProviderSAMLMetadataRefresh before its error is mapped onto the v1 variant.
func (s *ProviderCredentialsService) providerSAMLMetadataRefreshNative(ctx context.Context, r ProviderSAMLMetadataRefreshRequest) (sso.ProviderCredentialsRotateResult, error) {
	if s == nil || s.metadataApproval == nil || ctx == nil {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	binding := r.MetadataReference.Context()
	if !s.metadataApproval.matches(binding) || binding.ProviderID != r.ProviderID || binding.ProviderVersion != r.ExpectedVersion {
		return sso.ProviderCredentialsRotateResult{}, sso.ErrForbidden
	}
	return s.rotateIngress(ctx, sso.ProviderCredentialsRotateRequest{CommandID: r.CommandID, ProviderID: r.ProviderID, ExpectedVersion: r.ExpectedVersion}, identity.IdempotencyKey{}, metadataIngress{r.MetadataReference})
}

func (a SAMLMetadataRefreshApproval) matches(binding sso.CredentialReferenceContext) bool {
	return a.ProviderID != "" && a.ProviderID == binding.ProviderID && a.ProviderVersion != 0 && a.ProviderVersion == binding.ProviderVersion && a.SHA256 != [32]byte{} && a.SHA256 == binding.MetadataSHA256
}

func importSAMLMetadataRefresh(ctx context.Context, current providerSAMLConfiguration, document []byte, binding sso.CredentialReferenceContext, approval SAMLMetadataRefreshApproval) (providerSAMLConfiguration, error) {
	if !approval.matches(binding) || len(document) == 0 || len(document) > sso.SAMLIDPMetadataMaximumBytes {
		return providerSAMLConfiguration{}, sso.ErrForbidden
	}
	// Import at the immutable ingress deadline. Metadata must remain valid for
	// the complete admitted work window, not merely when preparation starts.
	metadata, err := saml.ImportIDPMetadata(ctx, document, current.IdP.EntityID, approval.SHA256, binding.ExpiresAt)
	if err != nil {
		return providerSAMLConfiguration{}, err
	}
	if metadata.RedirectEndpoint != current.IdP.RedirectEndpoint {
		return providerSAMLConfiguration{}, sso.ErrForbidden
	}
	overlap := false
	for _, previous := range current.IdP.SigningCertificates {
		for _, next := range metadata.SigningCertificates {
			if bytes.Equal(previous, next) {
				overlap = true
			}
		}
	}
	if !overlap {
		return providerSAMLConfiguration{}, sso.ErrForbidden
	}
	current.IdP.SigningCertificates = metadata.SigningCertificates
	current.MetadataSHA256 = hex.EncodeToString(approval.SHA256[:])
	return current, nil
}

func (p *ProviderCredentialsContributor) prepareSAMLMetadataRefresh(ctx context.Context, current providerSAMLConfiguration, originalProof []byte) error {
	if !p.refreshesSAMLMetadata() || p.service.metadataApproval == nil {
		return sso.ErrInvalidInput
	}
	base, ingress := p.service.base, p.credentialIngress()
	binding := ingress.Context()
	aad, err := ingress.encryptionContext()
	if err != nil || binding.EnvelopeKeyID != p.service.profile.IngressKeyID || ingress.EncryptedEnvelope().KeyReference() != p.service.profile.IngressKeyID {
		return sso.ErrForbidden
	}
	document, err := base.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: ingress.EncryptedEnvelope(), Context: aad})
	defer clear(document)
	if err != nil {
		return providerError(ctx, sso.ErrForbidden)
	}
	updated, err := importSAMLMetadataRefresh(ctx, current, document, binding, *p.service.metadataApproval)
	if err != nil {
		return providerError(ctx, err)
	}
	proof, err := rewrapEnablementProof(ctx, base, providerProtocolSAML, binding, originalProof)
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(updated)
	if err != nil || len(metadata) > providerConfigurationMaximumBytes {
		return sso.ErrUnavailable
	}
	clear(p.metadata)
	p.metadata, p.enablementProof = metadata, proof
	return nil
}

// rewrapEnablementProof re-seals the exact original domain proof of an enabled
// provider for its successor version, so the version-bound proof stays readable.
func rewrapEnablementProof(ctx context.Context, base *ProviderService, protocol string, binding sso.CredentialReferenceContext, wire []byte) ([]byte, error) {
	if base == nil || base.config.Envelope == nil || len(wire) == 0 || len(wire) > providerEnableProofMaximumBytes || binding.ProviderVersion == 0 || binding.ProviderVersion == math.MaxUint64 {
		return nil, sso.ErrInvalidInput
	}
	oldAAD, err := providerProofContext(protocol, binding.TenantID, binding.OrganizationID, binding.ProviderID, binding.ProviderVersion)
	if err != nil {
		return nil, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, sso.ErrUnavailable
	}
	plain, err := base.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: oldAAD})
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > 4096 {
		return nil, providerError(ctx, sso.ErrUnavailable)
	}
	var proof organization.DomainProof
	if json.Unmarshal(plain, &proof) != nil {
		return nil, sso.ErrUnavailable
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(plain, canonical) || string(proof.TenantID) != binding.TenantID || string(proof.OrganizationID) != binding.OrganizationID {
		return nil, sso.ErrUnavailable
	}
	newAAD, err := providerProofContext(protocol, binding.TenantID, binding.OrganizationID, binding.ProviderID, binding.ProviderVersion+1)
	if err != nil {
		return nil, err
	}
	// Re-encrypt the identical authenticated bytes. Do not construct a fresh
	// DomainProof, observe a new timestamp, or extend any original deadline.
	refreshed, err := base.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: base.config.KeyReference, Context: newAAD})
	if err != nil {
		return nil, providerError(ctx, err)
	}
	result, err := refreshed.MarshalBinary()
	if err != nil || len(result) > providerEnableProofMaximumBytes {
		return nil, sso.ErrUnavailable
	}
	return result, nil
}
