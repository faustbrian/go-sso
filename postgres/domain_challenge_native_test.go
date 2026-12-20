package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestDomainNativeRegisteredIssuerRetainsExactOriginalPlan(t *testing.T) {
	store, command, _, now := domainIssuerPreparationFixture(t)
	crypto, _, at, _ := providerLoginPayloadFixture(t)
	*at = now
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://unused@127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	counters := domainChallengeCounters(t, "domain_risk")
	spec, _ := command.Feature()
	command, counter, err := counters.PrepareCommandCounters(command, risk.Subject{Actor: string(spec.Binding.UserID), Resource: spec.Binding.RecordID, Network: "192.0.2.1"}, now)
	if err != nil {
		t.Fatal("prepare actual protected counter projection", err)
	}
	intent, valid := kernel.SSODomainChallengeCommandIntent(command)
	if !valid {
		t.Fatal("native counters invalidated selected domain command")
	}
	owner := &domainChallengeIssuer{store: store, command: command, intent: intent, crypto: crypto, issuedAt: now, expiresAt: now.Add(time.Hour), service: &ProviderService{}, counter: counter}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	owner.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{directory, counters, audits, lifecycle, owner, crypto.Issuer})
	if err != nil {
		t.Fatal("register actual typed native owners", err)
	}
	owner.coordinator, err = kernel.NewCoordinator(pool, owner.registry, kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	original, err := owner.plan(false)
	if err != nil {
		t.Fatal("admit original registered generation declaration", err)
	}
	if original.CapabilityIssuance != nil || original.Feature == nil || original.Feature.Contributor != kernel.SSODomainChallengeDescriptor() || *original.Lifecycle != kernel.SSODomainChallengeLifecycle(intent.Generation) {
		t.Fatal("original plan claimed issuance before native preparation")
	}
	wire, err := owner.generate(t.Context(), command, 3)
	if err != nil {
		t.Fatal(err)
	}
	restored, final, err := owner.RestoreFeaturePreparation(t.Context(), command, 3, wire)
	if err != nil {
		t.Fatal("retain exact native final issuance plan", err)
	}
	if restored != command || final.Feature == nil || *final.Feature != *original.Feature || final.Lifecycle == nil || *final.Lifecycle != *original.Lifecycle || final.CapabilityIssuance == nil || len(final.CapabilityIssuance.Grants) != 1 || final.CapabilityIssuance.Grants[0].Purpose != "identity.sso.domain-verify" || final.CapabilityIssuance.Grants[0].MaxUses != 1 {
		t.Fatal("native generation substituted original command, registration or one-use purpose")
	}
}

func domainChallengeCounters(t *testing.T, schema string) *riskpg.Repository {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 1, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err = policy.WithSSODomainChallenge()
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(riskpg.Config{Schema: schema, PolicyVersion: 1, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"test": bytes.Repeat([]byte{0x46}, 32)}, CurrentEnvelopeKey: "test", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{key}}, EnforceLockouts: true})
	if err != nil {
		t.Fatal(err)
	}
	return counters
}

func TestDomainNativeGenerationCheckpointsOneExactOriginalGrant(t *testing.T) {
	store, command, _, now := domainIssuerPreparationFixture(t)
	crypto, _, at, _ := providerLoginPayloadFixture(t)
	*at = now
	intent, _ := kernel.SSODomainChallengeCommandIntent(command)
	p := &domainChallengeIssuer{store: store, command: command, intent: intent, crypto: crypto, issuedAt: now, expiresAt: now.Add(time.Hour)}
	wire, err := p.generate(t.Context(), command, 3)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	prepared, err := authenticateDomainChallengePrepared(t.Context(), store, spec.Binding, intent, wire)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Native == nil || prepared.Native.Generation != 3 || prepared.Native.Plan.native().Grants[0].Purpose != "identity.sso.domain-verify" || prepared.Native.Plan.native().Grants[0].ProofFingerprint != prepared.Digest {
		t.Fatal("native original and generation custody diverged")
	}
	restored, err := crypto.Codec.RestorePreparation(t.Context(), spec.Binding, 3, prepared.Native.Plan.native(), prepared.Native.Checkpoint)
	if err != nil {
		t.Fatal("real issuer could not restore original", err)
	}
	plan, err := restored.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.Grants[0] != prepared.Native.Plan.native().Grants[0] {
		t.Fatal("native restored plan changed", err)
	}
	if err := p.restoreNative(t.Context(), command, 3, wire); err != nil {
		t.Fatal("native participant did not restore exact custody", err)
	}
	if err := p.restoreNative(t.Context(), command, 4, wire); err == nil {
		t.Fatal("native participant accepted a substituted preparation generation")
	}
	if _, err := p.GenerateFeaturePreparation(t.Context(), command, 3); err == nil {
		t.Fatal("direct generation bypassed admitted dispatch")
	}
	prepared.Native.Generation++
	changed, err := json.Marshal(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authenticateDomainChallengePrepared(t.Context(), store, spec.Binding, intent, changed); err == nil {
		t.Fatal("unauthenticated preparation generation accepted")
	}
}

func TestDomainNativePayloadBindsIndependentOwnershipAndGeneration(t *testing.T) {
	_, command, _, now := domainIssuerPreparationFixture(t)
	spec, _ := command.Feature()
	intent, _ := kernel.SSODomainChallengeCommandIntent(command)
	payload, err := domainChallengePayload(spec.Binding, intent, "https://identity.example", "identity", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if payload.Operation != "identity.sso.domain-verify" || payload.Subject != string(spec.Binding.UserID) || payload.Resource != intent.ClaimID || payload.Tenant != string(spec.Binding.TenantID) || payload.MaxUses != 1 || payload.Caveats["ownership-version"] != "7" || payload.Caveats["challenge-generation"] != "2" || payload.Caveats["method"] != "https-well-known" {
		t.Fatal("scope was not bound")
	}
	intent.ClaimID = "other"
	if _, err := domainChallengePayload(spec.Binding, intent, "https://identity.example", "identity", now, now.Add(time.Hour)); err == nil {
		t.Fatal("foreign claim accepted")
	}
}
