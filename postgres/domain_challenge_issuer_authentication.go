package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// domainChallengeIssuer owns one original native generation. The same instance
// is registered for preparation, execution and final checks; it is not a public
// serving profile or an Organization proof consumer.
type domainChallengeIssuer struct {
	store               *domainChallengeGenerationStore
	command             identity.Command
	intent              kernel.SSODomainChallengeIntent
	crypto              providerLoginPayloadConfig
	issuedAt, expiresAt time.Time
	service             *ProviderService
	admission           providerAdmission
	claim               organization.DomainClaim
	counter             kernel.CommandCounterPlan
	registry            *kernel.ContributorRegistry
	coordinator         *kernel.Coordinator
	prepared            capabilitypg.PreparedIssuance
	wire                []byte
	generation          uint64
	provider            *domainProviderSnapshot
}

func (*domainChallengeIssuer) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.domainChallengeIssuer(redacted)"))
}
func (*domainChallengeIssuer) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*domainChallengeIssuer) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// AuthenticateSSODomainChallengeIssuance authenticates only the native encrypted
// output selected by Kernel's original committed receipt. Kernel alone verifies
// the retained keyed fingerprint and original preparation generation before this
// callback; neither field is present in the native envelope. This method checks
// its SSO generation and exact original binding without borrowing a past cookie.
// Pass/fail grants no provenance object, present authority, selected-slot rights,
// expiry renewal or verified ownership. The observer and final Organization Work
// retain current-time and selection fences. No borrowed ciphertext is retained.
func (owner *domainChallengeIssuer) AuthenticateSSODomainChallengeIssuance(ctx context.Context, binding identity.CommandBinding, selected kernel.SSODomainChallengeIssuanceSelection, wire []byte) error {
	if ctx == nil || owner == nil || owner.store == nil {
		return sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if binding.ValidateFor(kernel.SSODomainChallengeOperation()) != nil || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) ||
		binding.TenantID != selected.TenantID || binding.UserID != selected.IssuerID || binding.CommandID != selected.CommandID || binding.RecordID != selected.Intent.ClaimID ||
		selected.Fingerprint == ([32]byte{}) || selected.PreparationGeneration == 0 {
		return sso.ErrForbidden
	}
	if _, err := kernel.SSODomainChallengeFields(selected.Intent); err != nil {
		return sso.ErrForbidden
	}
	prepared, err := authenticateDomainChallengePrepared(ctx, owner.store, binding, selected.Intent, wire)
	if err != nil {
		return err
	}
	if prepared.Digest != selected.Digest || !prepared.IssuedAt.Equal(selected.IssuedAt) || !prepared.ExpiresAt.Equal(selected.ExpiresAt) {
		return sso.ErrForbidden
	}
	if prepared.Native != nil {
		grant := prepared.Native.Plan.native().Grants[0]
		if prepared.Native.Generation != selected.PreparationGeneration || grant.Purpose != "identity.sso.domain-verify" || grant.MaxUses != 1 || grant.ProofFingerprint != prepared.Digest || !grant.ExpiresAt.Equal(prepared.ExpiresAt) {
			return sso.ErrForbidden
		}
	} else if owner.crypto.Codec != nil {
		return sso.ErrForbidden
	}
	return nil
}
