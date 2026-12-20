package postgres

import (
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDomainProviderPayloadBindsExactConfiguredProviderAndVersion(t *testing.T) {
	_, command, _, now := domainIssuerPreparationFixture(t)
	spec, _ := command.Feature()
	intent, _ := kernel.SSODomainChallengeCommandIntent(command)
	legacy, err := domainChallengePayload(spec.Binding, intent, "issuer", "audience", now, now.Add(time.Hour))
	if err != nil || len(legacy.Caveats) != 6 {
		t.Fatal("legacy six-caveat scope changed", err)
	}
	intent.ProviderID, intent.ProviderVersion = "configured-provider", 1
	bound, err := domainChallengePayload(spec.Binding, intent, "issuer", "audience", now, now.Add(time.Hour))
	if err != nil || len(bound.Caveats) != 8 || bound.Caveats["provider"] != "configured-provider" || bound.Caveats["provider-version"] != "1" {
		t.Fatal("provider-bound grant omitted exact native provider/version", err)
	}
	intent.ProviderVersion = 0
	if _, err := domainChallengePayload(spec.Binding, intent, "issuer", "audience", now, now.Add(time.Hour)); err == nil {
		t.Fatal("partial provider scope signed")
	}
}

func TestDomainProviderMigrationAvoidsValidatingRetainedHistoryUnderExclusiveLock(t *testing.T) {
	steps, err := (DomainChallengeProviderMigrationSource{Version: 1}).Load(t.Context())
	if err != nil || len(steps) != 1 {
		t.Fatal("load provider-bound migration", err)
	}
	if !strings.Contains(steps[0].UpSQL(), "octet_length(provider_id) BETWEEN 1 AND 128)) NOT VALID;") {
		t.Fatal("provider-pair CHECK validates retained generation history under ALTER lock")
	}
}
