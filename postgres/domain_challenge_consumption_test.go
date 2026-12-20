package postgres

import (
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDomainChallengeNativeConsumptionAuthenticatesOriginalGrant(t *testing.T) {
	store, command, _, now := domainIssuerPreparationFixture(t)
	crypto, _, at, _ := providerLoginPayloadFixture(t)
	*at = now
	intent, _ := kernel.SSODomainChallengeCommandIntent(command)
	owner := &domainChallengeIssuer{store: store, command: command, intent: intent, crypto: crypto, issuedAt: now, expiresAt: now.Add(time.Hour)}
	wire, err := owner.generate(t.Context(), command, 3)
	if err != nil {
		t.Fatal(err)
	}
	var prepared domainChallengeGenerationPrepared
	if err := json.Unmarshal(wire, &prepared); err != nil {
		t.Fatal(err)
	}
	original, _ := command.Feature()
	selected := kernel.SSODomainChallengeIssuanceSelection{TenantID: original.Binding.TenantID, IssuerID: original.Binding.UserID, CommandID: original.Binding.CommandID, Intent: intent, Fingerprint: [32]byte{1}, PreparationGeneration: 3, Digest: prepared.Digest, IssuedAt: prepared.IssuedAt, ExpiresAt: prepared.ExpiresAt}
	consuming := original.Binding
	consuming.OperationID, consuming.SchemaID, consuming.RecordID = "identity.organization.domain.evidence.apply", "organization-domain-evidence", intent.OrganizationID
	consuming.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	native, ok := any(owner).(kernel.SSODomainChallengeConsumptionPreparer)
	if !ok {
		t.Fatal("original native issuer cannot prepare its selected grant for proof consumption")
	}
	plan, err := native.PrepareSSODomainChallengeConsumption(t.Context(), original.Binding, consuming, selected, wire)
	if err != nil || prepared.Native == nil || plan != prepared.Native.Plan.native().Grants[0] {
		t.Fatal("native consumption did not preserve the actual original grant", err)
	}
	changed := selected
	changed.Intent.Generation++
	if _, err := native.PrepareSSODomainChallengeConsumption(t.Context(), original.Binding, consuming, changed, wire); err == nil {
		t.Fatal("stale or substituted selected generation authenticated")
	}
	consuming.RecordID = "foreign-organization"
	if _, err := native.PrepareSSODomainChallengeConsumption(t.Context(), original.Binding, consuming, selected, wire); err == nil {
		t.Fatal("foreign proof command authenticated original grant")
	}
}
