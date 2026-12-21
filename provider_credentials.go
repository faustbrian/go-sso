package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// SAMLSigningCredentialPurpose is the exact ingress purpose for SP signing
// credentials. A signing envelope is not an OIDC or OAuth 2.0 client secret.
const SAMLSigningCredentialPurpose = "sp-signing-key"

// SAMLIDPSigningCertificatesPurpose is the exact ingress purpose for a SAML
// IdP signing-certificate pin set. Its generation is the successor provider
// version, independent of the SP signing-credential generation.
const SAMLIDPSigningCertificatesPurpose = "idp-signing-certificates"

// SAMLIDPMetadataPurpose selects bounded metadata-document ingress rather than
// an explicit certificate replacement. Parsing, overlap validation and atomic
// installation remain with the native provider-version owner.
const SAMLIDPMetadataPurpose = "idp-metadata"

// SAMLIDPMetadataMaximumBytes leaves room in the existing 32768-byte encrypted
// credential reference for envelope framing. Larger documents require a
// separately selected custody profile, not relaxation of this ingress bound.
const SAMLIDPMetadataMaximumBytes = 24 * 1024

// SAMLSigningCredentialValidator validates locally borrowed signing material at
// the selected instant and returns its original exclusive validity cutoff.
// It is configured by trusted composition, not a request. It must honor
// cancellation, do no I/O, retain no bytes and never log the supplied bundle.
// This is wire validation only, not current provider or organization authority.
type SAMLSigningCredentialValidator func(ctx context.Context, bundle []byte, at time.Time) (validUntil time.Time, err error)

// CredentialReferenceContext is the complete immutable AAD for client-secret,
// SP-signing credential, IdP signing-certificate or metadata ingress. It selects neither
// current ownership nor permission. IDs and key identity are canonical 1..128
// printable ASCII bytes. Times must be UTC microsecond values with a positive
// lifetime. ProviderVersion is the current optimistic provider version. For IdP
// pins and metadata Generation must equal ProviderVersion+1 without overflow; other purposes
// use their independent credential successor. The native owner must verify
// both against current state.
type CredentialReferenceContext struct {
	TenantID, OrganizationID, ProviderID string
	Protocol, Purpose                    string
	Generation, ProviderVersion          uint64
	Audience, EnvelopeKeyID              string
	IssuedAt, ExpiresAt                  time.Time
	// MetadataSHA256 is required only for SAMLIDPMetadataPurpose. It must come
	// from independent approval, not a digest computed to trust a download.
	// Matching this digest proves consistency only, not metadata validity or
	// approval. Omission preserves historical non-metadata JSON contexts.
	MetadataSHA256 [32]byte `json:",omitzero"`
}

// EncryptionContext returns the exact non-secret authenticated binding for
// existing credential rotation: OIDC/OAuth 2.0 client secrets, SAML SP-signing
// keys and SAML IdP certificate pin sets. Metadata ingress is rejected; it uses
// the explicit MetadataEncryptionContext method and distinct reference type.
// No canonicalization, issuer/key lookup or lifetime renewal is performed.
func (c CredentialReferenceContext) EncryptionContext() (envelope.Context, error) {
	if c.Purpose == SAMLIDPMetadataPurpose {
		return envelope.Context{}, ErrInvalidInput
	}
	return c.encryptionContext()
}

func (c CredentialReferenceContext) encryptionContext() (envelope.Context, error) {
	metadata := c.Protocol == "saml" && c.Purpose == SAMLIDPMetadataPurpose
	if metadata != (c.MetadataSHA256 != [32]byte{}) {
		return envelope.Context{}, ErrInvalidInput
	}
	for _, value := range []string{c.TenantID, c.OrganizationID, c.ProviderID, c.EnvelopeKeyID} {
		if !providerClaimName(value) {
			return envelope.Context{}, ErrInvalidInput
		}
	}
	switch c.Protocol {
	case "oidc", "oauth2":
		if c.Purpose != "client-secret" {
			return envelope.Context{}, ErrInvalidInput
		}
	case "saml":
		switch c.Purpose {
		case SAMLSigningCredentialPurpose:
		case SAMLIDPSigningCertificatesPurpose, SAMLIDPMetadataPurpose:
			if c.ProviderVersion == ^uint64(0) || c.Generation != c.ProviderVersion+1 {
				return envelope.Context{}, ErrInvalidInput
			}
		default:
			return envelope.Context{}, ErrInvalidInput
		}
	default:
		return envelope.Context{}, ErrInvalidInput
	}
	if c.Audience != "identity.sso.provider.credentials-rotate" || c.Generation == 0 || c.ProviderVersion == 0 || !credentialReferenceTime(c.IssuedAt) || !credentialReferenceTime(c.ExpiresAt) || !c.ExpiresAt.After(c.IssuedAt) {
		return envelope.Context{}, ErrInvalidInput
	}
	fields := map[string]string{
		"owner": "sso/provider-credentials", "tenant": c.TenantID,
		"organization": c.OrganizationID, "provider": c.ProviderID,
		"protocol": c.Protocol, "purpose": c.Purpose,
		"generation":       strconv.FormatUint(c.Generation, 10),
		"provider-version": strconv.FormatUint(c.ProviderVersion, 10),
		"audience":         c.Audience, "key-id": c.EnvelopeKeyID,
		"issued-at":  c.IssuedAt.Format(time.RFC3339Nano),
		"expires-at": c.ExpiresAt.Format(time.RFC3339Nano),
	}
	if metadata {
		fields["metadata-sha256"] = hex.EncodeToString(c.MetadataSHA256[:])
	}
	return envelope.NewContext(fields)
}

func credentialReferenceTime(at time.Time) bool {
	return !at.IsZero() && at.Year() > 0 && at.Year() < 10000 && at == at.UTC().Truncate(time.Microsecond)
}

// EncryptedCredentialReference contains only authenticated envelope ciphertext
// and its immutable binding. It exposes no plaintext or bearer authority.
// Safe for concurrent reads; zero is invalid. Native consumers must authenticate
// it again with their configured envelope service and immutable ingress policy,
// including the current owner, key, audience, generation, version and lifetime.
type EncryptedCredentialReference struct {
	sealed  envelope.Envelope
	binding CredentialReferenceContext
	valid   bool
}

// NewEncryptedCredentialReference authenticates at most 32768 envelope bytes
// under the supplied exact binding and immediately clears temporary plaintext.
// This convenience factory neither ingests raw secrets nor grants authorization.
// The supplied service is not evidence of the native consumer's key authority.
// It borrows wire until return and snapshots authenticated immutable state.
// Callers must supply a bounded context; no deadline or retry is added here.
func NewEncryptedCredentialReference(ctx context.Context, service *envelope.Service, wire []byte, binding CredentialReferenceContext) (EncryptedCredentialReference, error) {
	// Metadata ingress has a distinct public type and explicit constructor.
	// Legacy rotation requests must never interpret XML as signing material.
	if binding.Purpose == SAMLIDPMetadataPurpose {
		return EncryptedCredentialReference{}, ErrInvalidInput
	}
	return newEncryptedCredentialReference(ctx, service, wire, binding)
}

func newEncryptedCredentialReference(ctx context.Context, service *envelope.Service, wire []byte, binding CredentialReferenceContext) (EncryptedCredentialReference, error) {
	if ctx == nil || service == nil || len(wire) == 0 || len(wire) > 32768 {
		return EncryptedCredentialReference{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return EncryptedCredentialReference{}, err
	}
	aad, err := binding.encryptionContext()
	if err != nil {
		return EncryptedCredentialReference{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return EncryptedCredentialReference{}, ErrInvalidInput
	}
	if sealed.KeyReference() != binding.EnvelopeKeyID {
		return EncryptedCredentialReference{}, ErrForbidden
	}
	plain, err := service.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if ctx.Err() != nil {
		return EncryptedCredentialReference{}, ctx.Err()
	}
	if err != nil || len(plain) == 0 || len(plain) > 32768 {
		return EncryptedCredentialReference{}, ErrForbidden
	}
	if binding.Purpose == SAMLIDPMetadataPurpose {
		if len(plain) > SAMLIDPMetadataMaximumBytes || sha256.Sum256(plain) != binding.MetadataSHA256 {
			return EncryptedCredentialReference{}, ErrForbidden
		}
	}
	return EncryptedCredentialReference{sealed: sealed, binding: binding, valid: true}, nil
}

// Context returns a detached non-authoritative binding, never the secret.
func (r EncryptedCredentialReference) Context() CredentialReferenceContext { return r.binding }

// EncryptedEnvelope explicitly projects immutable encrypted custody for trusted
// persistence or native reauthentication. Its binary representation is sensitive
// and must not be logged. The zero reference projects a zero envelope.
func (r EncryptedCredentialReference) EncryptedEnvelope() envelope.Envelope { return r.sealed }

// ValidateAt checks construction and the original half-open lifetime without
// renewing it. It proves no current permission, provider state or key authority.
func (r EncryptedCredentialReference) ValidateAt(at time.Time) error {
	if !r.valid || at.IsZero() {
		return ErrInvalidInput
	}
	if at.Before(r.binding.IssuedAt) || !at.Before(r.binding.ExpiresAt) {
		return ErrForbidden
	}
	return nil
}

func (EncryptedCredentialReference) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.EncryptedCredentialReference(redacted)"))
}
func (EncryptedCredentialReference) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (EncryptedCredentialReference) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// CredentialOverlapPolicy is an immutable closed no-overlap selection.
// Validate accepts only the original disabled-provider profile; enabled-provider
// cutover requires its explicit constructor and aware validator. Neither grants
// enablement, current authority, grace, drain or provider-network permission.
type CredentialOverlapPolicy struct {
	noOverlap        bool
	enabledNoOverlap bool
}

// NewNoCredentialOverlapPolicy selects immediate replacement with no retained
// usable predecessor. The zero policy is deliberately not a default selection.
func NewNoCredentialOverlapPolicy() CredentialOverlapPolicy {
	return CredentialOverlapPolicy{noOverlap: true}
}

// Validate accepts only the original disabled-provider selection, so existing
// consumers reject enabled cutover. It does not check current provider state.
func (p CredentialOverlapPolicy) Validate() error {
	if !p.noOverlap || p.enabledNoOverlap {
		return ErrInvalidInput
	}
	return nil
}

func (CredentialOverlapPolicy) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.CredentialOverlapPolicy(redacted)"))
}
func (CredentialOverlapPolicy) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CredentialOverlapPolicy) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// ProviderCredentialsRotateRequest initializes or replaces one disabled static
// provider's encrypted credential generation, for an OIDC/OAuth 2.0 client
// secret, a SAML SP signing key, or a SAML IdP signing-certificate pin set.
// Fresh org:sso-credentials
// authorization and current provider ownership/version are mandatory at the
// native transition. Preserve the complete original command across retries;
// there is deliberately no external idempotency key or implicit overlap policy.
// Enabled-provider cutover additionally requires an explicitly aware consumer
// and NewEnabledNoCredentialOverlapPolicy; ordinary consumers reject it.
type ProviderCredentialsRotateRequest struct {
	CommandID           identity.CommandID
	ProviderID          string
	ExpectedVersion     uint64
	CredentialReference EncryptedCredentialReference
	OverlapPolicy       CredentialOverlapPolicy
}

func (ProviderCredentialsRotateRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.ProviderCredentialsRotateRequest(redacted)"))
}
func (ProviderCredentialsRotateRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (ProviderCredentialsRotateRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// ProviderCredentialsRotateResult is redacted successor metadata and the sole
// native completion. Active describes credential activation, never provider
// enablement. Unknown requires reconciliation and cannot claim Active=true.
type ProviderCredentialsRotateResult struct {
	ProviderID             string
	Version                uint64
	Active                 bool
	ReconciliationRequired bool
	Completion             Completion
}
