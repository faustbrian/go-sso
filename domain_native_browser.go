package sso

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// NativeDomainChallengeRequest selects the initial DNS generation of a current
// requested claim. It grants no ownership or permission and accepts no actor,
// command ID, secret capability or externally supplied observation.
type NativeDomainChallengeRequest struct {
	ProviderID                     string
	ProviderVersion                uint64
	ClaimID, Domain                string
	OwnershipVersion, ClaimVersion uint64
}

// NativeDomainChallengePublication is committed public DNS metadata, not a
// bearer capability or proof. Value is the digest of the original signed native
// grant. Only an authenticated native committed issuance may supply it.
type NativeDomainChallengePublication struct {
	ProviderID                                 string
	ProviderVersion                            uint64
	ClaimID, Domain, Owner, Value              string
	OwnershipVersion, ClaimVersion, Generation uint64
	IssuedAt, ExpiresAt                        time.Time
}

// NativeDomainChallengeResult contains publication only after the actual native
// receipt and retained output authenticate as committed. Unknown/denied outcomes
// carry no publication. It is a projection, never an input granting authority.
type NativeDomainChallengeResult struct {
	Completion  identity.CommandResult
	Publication NativeDomainChallengePublication
}

// NativeDomainVerificationRequest binds one initial selected generation to an
// original client key. Matching historical keys recover without reobservation;
// changing any semantic field conflicts. It carries no observation or proof.
type NativeDomainVerificationRequest struct {
	ProviderID                                 string
	ProviderVersion                            uint64
	ClaimID, Domain                            string
	OwnershipVersion, ClaimVersion, Generation uint64
	Key                                        identity.IdempotencyKey
}
