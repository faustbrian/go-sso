package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

const domainChallengeIssueAudit = "identity.sso.issue_domain_challenge"

type domainChallengeNativeCustody struct {
	Generation                                          uint64
	Plan                                                providerLoginStoredPlan
	Checkpoint                                          []byte
	AdmissionStarted, AdmissionVerified, AdmissionUntil time.Time
}

// domainChallengePayload extends the existing SSO domain proof binding with the
// independent ownership and issuance versions required by the selected profile.
func domainChallengePayload(binding identity.CommandBinding, intent kernel.SSODomainChallengeIntent, issuer, audience string, issued, expires time.Time) (capability.Payload, error) {
	if binding.ValidateFor(kernel.SSODomainChallengeOperation()) != nil || binding.RecordID != intent.ClaimID || !providerID(issuer) || !providerID(audience) || issued.IsZero() || issued.Location() != time.UTC || issued.Nanosecond() != 0 || expires.Location() != time.UTC || expires.Nanosecond() != 0 || !expires.After(issued) || expires.Sub(issued) > 24*time.Hour {
		return capability.Payload{}, sso.ErrInvalidInput
	}
	if _, err := kernel.SSODomainChallengeFields(intent); err != nil {
		return capability.Payload{}, err
	}
	method := "dns-txt"
	if intent.Method == "https" {
		method = "https-well-known"
	}
	return capability.Payload{Version: 1, Issuer: issuer, Audiences: []string{audience}, Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: binding.RecordID, CorrelationID: binding.CorrelationID, Operation: "identity.sso.domain-verify", IssuedAt: issued, NotBefore: issued, ExpiresAt: expires, MaxUses: 1,
		Caveats: map[string]string{"organization": intent.OrganizationID, "domain": intent.Domain, "claim-version": strconv.FormatUint(intent.ClaimVersion, 10), "method": method, "ownership-version": strconv.FormatUint(intent.OwnershipVersion, 10), "challenge-generation": strconv.FormatUint(intent.Generation, 10)}}, nil
}

func (p *domainChallengeIssuer) generate(ctx context.Context, command identity.Command, generation uint64) ([]byte, error) {
	if p == nil || ctx == nil || command != p.command || generation == 0 || p.crypto.Issuer == nil || p.crypto.Codec == nil {
		return nil, sso.ErrForbidden
	}
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if !ok || intent != p.intent {
		return nil, sso.ErrForbidden
	}
	payload, err := domainChallengePayload(spec.Binding, intent, p.crypto.CapabilityIssuer, p.crypto.Audience, p.issuedAt, p.expiresAt)
	if err != nil {
		return nil, err
	}
	issued, err := p.crypto.Issuer.Prepare(ctx, spec.Binding, []capability.Payload{payload})
	if err != nil {
		return nil, err
	}
	plan, err := issued.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, sso.ErrForbidden
	}
	native := &domainChallengeNativeCustody{Generation: generation, Plan: providerLoginStoredPlan{Contributor: plan.Contributor, Grant: providerLoginStoredGrant(plan.Grants[0])}, AdmissionStarted: p.admission.started, AdmissionVerified: p.admission.verified, AdmissionUntil: p.admission.until}
	var proof []byte
	native.Checkpoint, err = p.crypto.Codec.CheckpointPreparation(ctx, issued, generation, func(ctx context.Context, index uint16, wire []byte) error {
		if index != 0 || len(proof) != 0 || len(wire) == 0 || len(wire) > 16<<10 {
			return sso.ErrForbidden
		}
		proof = bytes.Clone(wire)
		return ctx.Err()
	})
	defer clear(proof)
	if err != nil {
		return nil, err
	}
	return p.store.prepareNative(ctx, command, sha256.Sum256(proof), p.issuedAt, p.expiresAt, proof, native)
}

func (p *domainChallengeIssuer) restoreNative(ctx context.Context, command identity.Command, generation uint64, wire []byte) error {
	if p == nil || ctx == nil || command != p.command || generation == 0 || p.crypto.Codec == nil {
		return sso.ErrForbidden
	}
	spec, _ := command.Feature()
	prepared, err := authenticateDomainChallengePrepared(ctx, p.store, spec.Binding, p.intent, wire)
	if err != nil {
		return err
	}
	native := prepared.Native
	if native != nil && (!native.AdmissionStarted.Equal(p.admission.started) || !native.AdmissionVerified.Equal(p.admission.verified) || !native.AdmissionUntil.Equal(p.admission.until)) {
		return sso.ErrForbidden
	}
	if native == nil || native.Generation != generation || native.Plan.native().Grants[0].Purpose != "identity.sso.domain-verify" || native.Plan.native().Grants[0].MaxUses != 1 || native.Plan.native().Grants[0].ProofFingerprint != prepared.Digest || !native.Plan.native().Grants[0].ExpiresAt.Equal(prepared.ExpiresAt) || !p.issuedAt.Equal(prepared.IssuedAt) || !p.expiresAt.Equal(prepared.ExpiresAt) {
		return sso.ErrForbidden
	}
	original, err := p.crypto.Codec.RestorePreparation(ctx, spec.Binding, generation, native.Plan.native(), native.Checkpoint)
	if err != nil {
		return err
	}
	p.prepared, p.generation, p.wire = original, generation, bytes.Clone(wire)
	return nil
}

func (*domainChallengeIssuer) Descriptor() kernel.ContributorDescriptor {
	return kernel.SSODomainChallengeDescriptor()
}
func (*domainChallengeIssuer) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSODomainChallengeOperation()}
}

// Direct generation is deliberately unavailable: only the admission object's
// Generate is dispatched after Kernel acknowledges original admission custody.
func (*domainChallengeIssuer) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, sso.ErrForbidden
}

func (p *domainChallengeIssuer) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if err := p.restoreNative(ctx, command, generation, wire); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plan, err := p.plan(true)
	return p.command, plan, err
}

// Canonical framing rejects extra fields before the native codec receives its
// borrowed original checkpoint; the codec itself authenticates signed custody.
func canonicalDomainNativeWire(wire []byte) bool {
	var p domainChallengeGenerationPrepared
	if len(wire) == 0 || len(wire) > 96<<10 || json.Unmarshal(wire, &p) != nil {
		return false
	}
	canonical, err := json.Marshal(p)
	return err == nil && bytes.Equal(canonical, wire)
}
