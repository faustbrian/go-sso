//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type domainNativeCounts struct{ commands, challenges, selected, grants, audits, events int }

func domainNativeEffectCounts(t *testing.T, f *orgFixture) domainNativeCounts {
	t.Helper()
	var counts domainNativeCounts
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.domain-challenge' AND state='committed'),
 (SELECT count(*) FROM sso.domain_challenge_generation_history),
 (SELECT count(*) FROM sso.domain_challenge_generation_slots),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.sso.domain-verify'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.issue_domain_challenge' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.domain_challenge.issued.v1')`).Scan(&counts.commands, &counts.challenges, &counts.selected, &counts.grants, &counts.audits, &counts.events)
	if err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestDomainNativeInitialIssuanceCommitsOnlyWithOriginalBrowserCustody(t *testing.T) {
	newDomainNativeInitialIssuance(t)
}

func newDomainNativeInitialIssuance(t *testing.T) (*orgFixture, *ssopg.DomainChallengeIssuerForTest, ssopg.ProviderServiceConfig, ssopg.ProviderUpdateBrowserConfig, capabilitypg.IssuerConfig, capabilitypg.IssuancePreparationConfig) {
	t.Helper()
	capabilityBundle, concurrent := capabilityMigrations(t, 354, "native_sso_domain_capability")
	f, _, config := newProviderFixtureWithUpdates(t, false,
		sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319},
	)
	dbConfig, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbConfig.Database = f.database
	db := stdlib.OpenDB(*dbConfig)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// The provider fixture appends its own version 320 after caller extras.
	// Extend its accepted history afterward rather than reordering that source.
	history := append(migrationList{}, f.history...)
	for _, source := range []migrations.Source{
		organizationpg.DomainClaimMigrationSource{Version: 350},
		organizationpg.DomainEvidenceMigrationSource{Version: 351},
		ssopg.DomainChallengeMigrationSource{Version: 352},
		ssopg.DomainChallengeGenerationMigrationSource{Version: 353},
	} {
		loaded, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, loaded...)
	}
	history = append(history, capabilityBundle)
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("install or replay native domain generation history", err)
		}
	}
	installConcurrentMigrations(t, f.ctx, backend, concurrent)
	f.domains = organization.DomainConfig{Version: 1, MaximumClaims: 10, EvidenceMaximumAge: time.Hour}
	f.compose(t)
	reserved, err := f.service.PrepareReserveDomain(f.ctx, organization.DomainClaimRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ClaimID: "native-initial", Domain: "example.com", OrganizationVersion: 1, CorrelationID: "native-domain-reserve"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	claimResult, err := f.service.Execute(f.ctx, reserved)
	if err != nil || claimResult.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("reserve actual organization-owned claim", err)
	}
	claim, err := config.Organizations.Read(f.ctx, organization.Query{Operation: organization.GetDomainClaim, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", DomainClaimID: "native-initial"})
	if err != nil {
		t.Fatal(err)
	}
	intent := kernel.SSODomainChallengeIntent{OrganizationID: string(claim.Organization.ID), ClaimID: string(claim.DomainClaim.ID), Domain: claim.DomainClaim.Domain, OwnershipVersion: claim.Organization.Version, ClaimVersion: claim.DomainClaim.Version, Method: "dns", Generation: 1}
	config.Counters = ssopg.DomainChallengeCountersForTest(t)
	csrfKey, err := session.NewCSRFKey(1, bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := providerUpdateBrowserCSRF(f.ctx, f, csrfKey, csrf); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderUpdateBrowserConfig{TenantID: "org-test-basic", OrganizationID: intent.OrganizationID, Network: "127.0.0.1", Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: csrf, CSRFKeys: []session.CSRFKey{csrfKey}, Authority: providerUpdateOwner(t, time.Now().UTC().Add(time.Hour))}
	signing := bytes.Repeat([]byte{0x72}, 32)
	signer, err := capability.NewHMACSHA256Signer("domain", signing)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signing)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example", ID: "domain", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	crypto := capabilitypg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.example", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "identity", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0x73}}, PreparationTimeout: time.Second}
	preparation := capabilitypg.IssuancePreparationConfig{Deployment: "domain-native-test", ActiveEnvelopeKey: "domain", EnvelopeKeys: map[string][]byte{"domain": bytes.Repeat([]byte{0x74}, 32)}, VerificationKeys: []capabilitypg.PreparationVerificationKey{{ID: "domain", HMAC: signing}}, Clock: time.Now}
	before := domainNativeEffectCounts(t, f)
	wrong := browser
	wrong.CSRF, err = session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if owner, err := ssopg.NewDomainChallengeIssuerForTest(f.ctx, f.pool, config, wrong, crypto, preparation, intent, claim.DomainClaim); !errors.Is(err, sso.ErrForbidden) || owner != nil {
		t.Fatal("missing original CSRF admitted native generation", err)
	}
	if domainNativeEffectCounts(t, f) != before {
		t.Fatal("browser denial created native domain effects")
	}
	owner, err := ssopg.NewDomainChallengeIssuerForTest(f.ctx, f.pool, config, browser, crypto, preparation, intent, claim.DomainClaim)
	if err != nil {
		t.Fatal("admit original native browser issuer", err)
	}
	issued, err := owner.IssueForTest(f.ctx)
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted || issued.Feature == nil || issued.Feature.Operation != kernel.SSODomainChallengeOperation() || issued.Feature.BeforeVersion != 0 || issued.Feature.AfterVersion != 1 {
		t.Fatal("first native domain generation did not commit", issued.Outcome, err)
	}
	if got := domainNativeEffectCounts(t, f); got != (domainNativeCounts{commands: 1, challenges: 1, selected: 1, grants: 1, audits: 1, events: 1}) {
		t.Fatalf("initial native effects = %+v", got)
	}
	replayed, err := owner.IssueForTest(f.ctx)
	if err != nil || !reflect.DeepEqual(replayed, issued) || domainNativeEffectCounts(t, f) != (domainNativeCounts{commands: 1, challenges: 1, selected: 1, grants: 1, audits: 1, events: 1}) {
		t.Fatal("original issuance retry changed command or repeated native effects", err)
	}
	var requested, proofAbsent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='requested' AND version=1,NOT EXISTS(SELECT 1 FROM organization.domain_evidence) FROM organization.domain_claims WHERE tenant_id='org-test-basic' AND organization_id=$1 AND claim_id='native-initial'`, intent.OrganizationID).Scan(&requested, &proofAbsent); err != nil || !requested || !proofAbsent {
		t.Fatal("issuing a challenge changed Organization proof authority", err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if result, err := owner.IssueForTest(ctx); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("cancelled invocation returned an issuing success")
	}
	f.history = history
	return f, owner, config, browser, crypto, preparation
}
