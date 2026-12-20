//go:build integration

package postgres_test

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
	"github.com/faustbrian/go-sso"
	domainverification "github.com/faustbrian/go-sso/domain-verification"
	"github.com/miekg/dns"
)

func TestDomainNativeSelectedIssuanceCommitsOneOriginalProof(t *testing.T) {
	f, issuer, _, _, _, _ := newDomainNativeInitialIssuance(t)
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	zone := &dnsZone{records: map[string]string{}, ttl: 60}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(zone.serve)}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	resolver, err := domainverification.NewDNSResolver(packet.LocalAddr().String(), time.Second, 4096, 16)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := domainverification.NewProfile(domainverification.ProfileConfig{MaximumDuration: time.Second, ObservationTTL: time.Minute, MaxConcurrent: 2, Clock: clock.System{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := domainverification.NewEngine(profile, resolver)
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := memory.New(memory.Options{MaxKeys: 32, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	rate, err := ratelimit.NewService(limiter)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "native-domain-proof", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 20, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	admission := sso.DomainObservationRateConfig{Clock: clock.System{}, MaximumDuration: time.Second, Rate: rate, Policy: policy}
	publication, value, err := issuer.PublicationForTest(f.ctx)
	if err != nil || publication != "_golib-sso.example.com." || !strings.HasPrefix(value, "golib-sso=") {
		t.Fatal("committed native issuance did not supply exact publication", err)
	}
	var key [32]byte
	key[0] = 0x76
	zone.publish(publication, "golib-sso="+strings.Repeat("0", 64))
	if _, _, err := issuer.PrepareDomainProofForTest(f.ctx, f.service, engine, admission, key, 1); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("wrong native DNS publication prepared proof", err)
	}
	queries := zone.queries.Load()
	if _, _, err := issuer.PrepareDomainProofForTest(f.ctx, f.service, engine, admission, key, 2); !errors.Is(err, sso.ErrConflict) || zone.queries.Load() != queries {
		t.Fatal("stale expected generation reached DNS", err)
	}
	var proofCount, used int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.domain_evidence),(SELECT count(*) FROM public.capability_identity_one_use WHERE uses>0)`).Scan(&proofCount, &used); err != nil || proofCount != 0 || used != 0 {
		t.Fatal("denied publication consumed capability or made proof", err)
	}
	zone.publish(publication, value)
	facade, command, err := issuer.PrepareDomainProofForTest(f.ctx, f.service, engine, admission, key, 1)
	if err != nil {
		t.Fatal("prepare actual selected native proof", err)
	}
	// This separate observation/command is prepared while the original claim
	// version still matches. It must not acquire a second use after the winner.
	replayFacade, replayCommand, err := issuer.PrepareDomainProofForTest(f.ctx, f.service, engine, admission, key, 1)
	if err != nil {
		t.Fatal("prepare competing original-capability consumer", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.domain_evidence`).Scan(&proofCount); err != nil || proofCount != 0 {
		t.Fatal("prepared observation became proof before native commit", err)
	}
	verified, err := facade.ApplyDomainEvidence(f.ctx, command)
	if err != nil || verified.Receipt.Outcome != identity.CommitOutcomeCommitted || verified.Proof.ClaimID != "native-initial" || verified.Proof.Domain != "example.com" || verified.Proof.ProofVersion != 1 {
		t.Fatal("native selected issuance did not commit authoritative proof", err)
	}
	var audits, events, commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.domain_evidence),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE uses=1 AND purpose='identity.sso.domain-verify'),
 (SELECT count(*) FROM audit.records WHERE action='identity.organization.verify_domain' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='domain_claim.verified.v1'),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.organization.domain.evidence.apply' AND state='committed')`).Scan(&proofCount, &used, &audits, &events, &commands); err != nil || proofCount != 1 || used != 1 || audits != 1 || events != 1 || commands != 1 {
		t.Fatalf("proof/capability/audit/event/command effects %d/%d/%d/%d/%d: %v", proofCount, used, audits, events, commands, err)
	}
	retry, err := facade.ApplyDomainEvidence(f.ctx, command)
	if err != nil || retry.Proof != verified.Proof || retry.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original proof retry did not retain original committed result", err)
	}
	replay, err := replayFacade.ApplyDomainEvidence(f.ctx, replayCommand)
	if err == nil || replay.Receipt.Outcome == identity.CommitOutcomeCommitted || replay.Proof != (organization.DomainProof{}) {
		t.Fatal("separate original-capability command replayed ownership effect", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.domain_evidence),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE uses=1 AND purpose='identity.sso.domain-verify'),
 (SELECT count(*) FROM audit.records WHERE action='identity.organization.verify_domain' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='domain_claim.verified.v1')`).Scan(&proofCount, &used, &audits, &events); err != nil || proofCount != 1 || used != 1 || audits != 1 || events != 1 {
		t.Fatal("replay repeated native ownership effects", err)
	}
	if _, _, err := issuer.PrepareDomainProofForTest(f.ctx, f.service, engine, admission, key, 1); err == nil {
		t.Fatal("replayed original challenge prepared fresh ownership proof")
	}
}
