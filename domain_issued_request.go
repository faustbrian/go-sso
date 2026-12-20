package sso

import (
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// IssuedDomainProofSpec is non-authoritative observation metadata projected by
// the native issuer after authenticating its committed original generation.
// It contains no capability, routing permission, proof result or network policy.
// Constructing it does not authenticate issuance or current selection; the native
// consuming Work must independently establish those facts before proof commitment.
type IssuedDomainProofSpec struct {
	Claim                        organization.DomainClaim
	ActorID                      identity.UserID
	CommandID                    identity.CommandID
	Method                       DomainProofMethod
	ChallengeDigest              string
	IssuedAt, ExpiresAt          time.Time
	OwnershipVersion, Generation uint64
}

func (IssuedDomainProofSpec) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sso.IssuedDomainProofSpec(redacted)"))
}
func (IssuedDomainProofSpec) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (IssuedDomainProofSpec) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (s IssuedDomainProofSpec) validate() error {
	domain, err := organization.CanonicalDomain(s.Claim.Domain)
	_, commandErr := identity.ParseCommandID(string(s.CommandID))
	if err != nil || commandErr != nil || domain != s.Claim.Domain || !safe(string(s.Claim.TenantID)) || !safe(string(s.Claim.OrganizationID)) || !safe(string(s.Claim.ID)) || !safe(string(s.ActorID)) ||
		s.Claim.State != organization.DomainRequested || s.Claim.Version != 1 || s.OwnershipVersion == 0 || s.Generation == 0 || !canonicalDigest(s.ChallengeDigest) || s.Method != DomainProofDNS && s.Method != DomainProofHTTPS {
		return ErrInvalidInput
	}
	if s.IssuedAt.IsZero() || s.IssuedAt.Location() != time.UTC || s.ExpiresAt.Location() != time.UTC || !s.IssuedAt.Equal(s.IssuedAt.Truncate(time.Microsecond)) || !s.ExpiresAt.Equal(s.ExpiresAt.Truncate(time.Microsecond)) ||
		!s.ExpiresAt.After(s.IssuedAt) || s.ExpiresAt.Sub(s.IssuedAt) > 24*time.Hour || s.Method == DomainProofDNS && len("_golib-sso."+s.Claim.Domain+".") > 254 {
		return ErrInvalidInput
	}
	return nil
}

// NewIssuedDomainProofRequest freezes trusted native issuance metadata for the
// selected observation engine. Structural validation grants no issuance or proof
// authority. Native composition must bind the engine's exact returned request to
// authenticated original issuance and current selection in the same proof Work.
// Legacy DomainObserver does not accept this independent generation profile.
func NewIssuedDomainProofRequest(spec IssuedDomainProofSpec) (DomainProofRequest, error) {
	if err := spec.validate(); err != nil {
		return DomainProofRequest{}, err
	}
	return DomainProofRequest{issued: spec, native: true}, nil
}

// OwnershipVersion identifies the original native organization snapshot. Legacy
// generation-free requests return zero; it is never current owner authority.
func (r DomainProofRequest) OwnershipVersion() uint64 { return r.issued.OwnershipVersion }

// Generation identifies original native SSO issuance, not Organization proof
// version. Legacy requests return zero; a scalar generation grants no authority.
func (r DomainProofRequest) Generation() uint64 { return r.issued.Generation }
