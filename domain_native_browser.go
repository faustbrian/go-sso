package sso

import (
	"fmt"
	"log/slog"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// NativeDomainChallengeRequest selects the initial generation of a current
// requested claim for one proof method, DomainProofDNS or DomainProofHTTPS;
// the zero method is refused. It grants no ownership or permission and accepts
// no actor, command ID, secret capability or externally supplied observation.
type NativeDomainChallengeRequest struct {
	ProviderID                     string
	ProviderVersion                uint64
	ClaimID, Domain                string
	OwnershipVersion, ClaimVersion uint64
	Method                         DomainProofMethod
}

// NativeDomainChallengePublication is committed public proof metadata, not a
// bearer capability or proof. For DomainProofDNS, Owner is the TXT record name
// and Value its exact text; for DomainProofHTTPS, Owner is the exact
// https://{domain}/.well-known/golib-sso URL and Value the exact response body.
// Value carries the digest of the original signed native grant. Only an
// authenticated native committed issuance may supply it.
type NativeDomainChallengePublication struct {
	ProviderID                                 string
	ProviderVersion                            uint64
	ClaimID, Domain, Owner, Value              string
	OwnershipVersion, ClaimVersion, Generation uint64
	IssuedAt, ExpiresAt                        time.Time
	Method                                     DomainProofMethod
}

// NativeDomainChallengeResult contains publication only after the actual native
// receipt and retained output authenticate as committed. Unknown/denied outcomes
// carry no publication. It is a projection, never an input granting authority.
type NativeDomainChallengeResult struct {
	Completion  identity.CommandResult
	Publication NativeDomainChallengePublication
}

// NativeDomainVerificationRequest binds one initial selected generation and
// its proof method to an original client key. Matching historical keys recover
// without reobservation; changing any semantic field, the method included,
// conflicts. It carries no observation or proof: the server observes.
type NativeDomainVerificationRequest struct {
	ProviderID                                 string
	ProviderVersion                            uint64
	ClaimID, Domain                            string
	OwnershipVersion, ClaimVersion, Generation uint64
	Method                                     DomainProofMethod
	Key                                        identity.IdempotencyKey
}

func (NativeDomainVerificationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.NativeDomainVerificationRequest(redacted)"))
}
func (NativeDomainVerificationRequest) LogValue() slog.Value {
	return slog.StringValue("sso.NativeDomainVerificationRequest(redacted)")
}
func (NativeDomainVerificationRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (NativeDomainVerificationRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
