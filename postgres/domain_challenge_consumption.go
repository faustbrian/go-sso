package postgres

import (
	"context"
	"encoding/json"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

var _ kernel.SSODomainChallengeConsumptionPreparer = (*domainChallengeIssuer)(nil)

// Kernel invokes this only after authenticating the original committed receipt,
// registered issuer, retained keyed plan and original preparation generation.
// The original capability never leaves this native owner: only the capability
// adapter's authenticated immutable consumption metadata is returned.
func (p *domainChallengeIssuer) PrepareSSODomainChallengeConsumption(ctx context.Context, original, consuming identity.CommandBinding, selected kernel.SSODomainChallengeIssuanceSelection, wire []byte) (kernel.CapabilityPlan, error) {
	if p == nil || p.crypto.Issuer == nil || p.crypto.Codec == nil {
		return kernel.CapabilityPlan{}, sso.ErrInvalidInput
	}
	if err := p.AuthenticateSSODomainChallengeIssuance(ctx, original, selected, wire); err != nil {
		return kernel.CapabilityPlan{}, err
	}
	var prepared domainChallengeGenerationPrepared
	if json.Unmarshal(wire, &prepared) != nil || prepared.Native == nil {
		return kernel.CapabilityPlan{}, sso.ErrForbidden
	}
	aad, err := domainChallengeGenerationContext(prepared)
	if err != nil {
		return kernel.CapabilityPlan{}, err
	}
	sealed, err := envelope.ParseEnvelope(prepared.Ciphertext)
	if err != nil {
		return kernel.CapabilityPlan{}, sso.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, p.store.config.MaximumDuration)
	defer cancel()
	plain, err := p.store.config.Envelope.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return kernel.CapabilityPlan{}, storeError(bounded, err)
	}
	proof, err := capability.ParseProof(string(plain), capability.DefaultLimits())
	if err != nil {
		return kernel.CapabilityPlan{}, sso.ErrForbidden
	}
	defer func() {
		_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	return p.crypto.Issuer.PrepareSSODomainChallengeConsumption(bounded, consuming, proof, prepared.Native.Plan.native().Grants[0].ReplayKeyVersion, selected)
}
