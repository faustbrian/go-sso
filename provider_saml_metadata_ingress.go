package sso

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// MetadataEncryptionContext returns metadata-only ingress AAD for independent
// envelope creation. It requires the SAMLIDPMetadataPurpose, an independently
// approved nonzero digest and successor provider version. It authenticates no
// metadata or current authorization. Legacy EncryptionContext rejects it.
func (c CredentialReferenceContext) MetadataEncryptionContext() (envelope.Context, error) {
	if c.Protocol != "saml" || c.Purpose != SAMLIDPMetadataPurpose {
		return envelope.Context{}, ErrInvalidInput
	}
	return c.encryptionContext()
}

// SAMLIDPMetadataReference is immutable encrypted document ingress for an
// explicitly selected native metadata-refresh operation. It cannot be used as
// an EncryptedCredentialReference in existing generic rotation requests. Zero
// is invalid; copies support concurrent reads. It neither validates XML nor
// establishes independent digest approval, overlap or current authority.
type SAMLIDPMetadataReference struct{ reference EncryptedCredentialReference }

// NewSAMLIDPMetadataReference authenticates the existing credential context with
// the metadata-only purpose, nonzero independently approved MetadataSHA256 and
// successor provider-version generation. Plaintext must contain 1..24576 bytes
// matching that digest; the complete envelope remains bounded to 32768 bytes.
// The supplied envelope service proves custody, not native key authority or
// metadata approval. Trusted composition must source the pin independently.
//
// It borrows wire synchronously, retains only encrypted custody and clears
// temporary plaintext. It retrieves no metadata; the borrowed envelope service
// may perform I/O, so supply a bounded context. Errors and
// ownership follow NewEncryptedCredentialReference; the legacy constructor
// rejects this purpose. Parsing and overlap validation before atomic native
// installation are mandatory downstream and are not implemented by this type.
func NewSAMLIDPMetadataReference(ctx context.Context, service *envelope.Service, wire []byte, binding CredentialReferenceContext) (SAMLIDPMetadataReference, error) {
	if binding.Protocol != "saml" || binding.Purpose != SAMLIDPMetadataPurpose {
		return SAMLIDPMetadataReference{}, ErrInvalidInput
	}
	reference, err := newEncryptedCredentialReference(ctx, service, wire, binding)
	if err != nil {
		return SAMLIDPMetadataReference{}, err
	}
	return SAMLIDPMetadataReference{reference: reference}, nil
}

// Context returns a detached binding, not permission to change provider trust.
func (r SAMLIDPMetadataReference) Context() CredentialReferenceContext { return r.reference.Context() }

// EncryptedEnvelope projects immutable encrypted custody for explicit native
// reauthentication. Do not log its binary representation. Zero projects zero.
func (r SAMLIDPMetadataReference) EncryptedEnvelope() envelope.Envelope {
	return r.reference.EncryptedEnvelope()
}

// ValidateAt checks construction and the original half-open ingress lifetime
// without renewal; it proves no current provider, approval or key authority.
func (r SAMLIDPMetadataReference) ValidateAt(at time.Time) error { return r.reference.ValidateAt(at) }

func (SAMLIDPMetadataReference) Format(w fmt.State, _ rune) {
	_, _ = fmt.Fprint(w, "sso.SAMLIDPMetadataReference(redacted)")
}
func (SAMLIDPMetadataReference) LogValue() slog.Value {
	return slog.StringValue("sso.SAMLIDPMetadataReference(redacted)")
}
func (SAMLIDPMetadataReference) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (SAMLIDPMetadataReference) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
