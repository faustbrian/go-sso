package sso_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-sso"
)

// This is a unit fixture for the domain challenge workflow. Organization
// preparation is go-organization's real Service over in-memory owners, so the
// evidence command is genuine; persistence, apply and recovery are fakes. The
// postgres suite proves the same flow against the native owners.

type flowClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *flowClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *flowClock) set(at time.Time) { c.mu.Lock(); c.now = at; c.mu.Unlock() }

type flowSessions struct{ observation session.SessionObservation }

func (r *flowSessions) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return r.observation, nil
}

type flowPolicy struct {
	mu       sync.Mutex
	outcome  authorization.Outcome
	revision authorization.Revision
	err      error
}

func (p *flowPolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return authorization.Decision{}, p.err
	}
	return authorization.Decision{Outcome: p.outcome, Revision: p.revision}, nil
}

type flowOwner struct{ view organization.View }

func (o *flowOwner) Read(context.Context, organization.Query) (organization.View, error) {
	return o.view, nil
}

type flowClaims struct {
	view organization.View
	err  error
}

func (c *flowClaims) GetDomainClaim(context.Context, organization.DomainClaimReadRequest) (organization.View, error) {
	return c.view, c.err
}

type flowStore struct {
	mu          sync.Mutex
	states      map[sso.DomainChallengeKey]sso.DomainChallengeState
	createErr   error
	loadErr     error
	recoveryErr error
	replace     func(sso.ChallengeRecord) sso.ChallengeRecord
}

func (s *flowStore) CreateDomainChallenge(_ context.Context, r sso.ChallengeRecord) (sso.ChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createErr != nil {
		return sso.ChallengeRecord{}, s.createErr
	}
	if s.replace != nil {
		r = s.replace(r)
	}
	s.states[r.Key()] = sso.DomainChallengeState{Challenge: r}
	return r, nil
}

func (s *flowStore) LoadDomainChallenge(_ context.Context, key sso.DomainChallengeKey) (sso.DomainChallengeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return sso.DomainChallengeState{}, s.loadErr
	}
	state, ok := s.states[key]
	if !ok {
		return sso.DomainChallengeState{}, sso.ErrForbidden
	}
	return state, nil
}

func (s *flowStore) SaveDomainRecovery(_ context.Context, key sso.DomainChallengeKey, binding identity.CommandBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recoveryErr != nil {
		return s.recoveryErr
	}
	state := s.states[key]
	state.Recovery = binding
	s.states[key] = state
	return nil
}

type flowEngine struct {
	observe func(context.Context, sso.DomainProofRequest) (sso.DomainProofObservation, error)
	calls   int
}

func (e *flowEngine) Observe(ctx context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
	e.calls++
	return e.observe(ctx, r)
}

type flowAuthority struct {
	org      *organization.Service
	auth     organization.Authentication
	observer organization.DomainEvidenceObserver
	apply    func(organization.DomainEvidenceCommand) (organization.DomainEvidenceResult, error)
	recover  func(identity.CommandID) (organization.DomainEvidenceResult, error)
	proof    func(organization.DomainProofKey) (organization.DomainProof, error)
	// unbuilt makes Prepare succeed without building a command, as a
	// third-party authority behind the interface could.
	unbuilt bool
}

func (a *flowAuthority) Prepare(ctx context.Context, r organization.DomainEvidenceRequest) (organization.DomainEvidenceCommand, error) {
	if a.unbuilt {
		return organization.DomainEvidenceCommand{}, nil
	}
	r.Claim.Authentication = a.auth
	return a.org.PrepareDomainEvidence(ctx, r, a.observer)
}
func (a *flowAuthority) ApplyDomainEvidence(_ context.Context, c organization.DomainEvidenceCommand) (organization.DomainEvidenceResult, error) {
	return a.apply(c)
}
func (a *flowAuthority) RecoverDomainEvidence(_ context.Context, id identity.CommandID) (organization.DomainEvidenceResult, error) {
	return a.recover(id)
}
func (a *flowAuthority) GetDomainProof(_ context.Context, key organization.DomainProofKey) (organization.DomainProof, error) {
	return a.proof(key)
}

type flowFactory struct {
	authority *flowAuthority
	err       error
	bindings  []identity.CommandBinding
}

func (f *flowFactory) DomainEvidence(_ organization.Authentication, _ string, binding identity.CommandBinding) (sso.DomainEvidenceAuthority, error) {
	f.bindings = append(f.bindings, binding)
	if f.err != nil {
		return nil, f.err
	}
	return f.authority, nil
}

type flowLimiter struct {
	mu     sync.Mutex
	deny   bool
	err    error
	admits int
}

func (l *flowLimiter) Name() string { return "flow" }
func (l *flowLimiter) Admit(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.admits++
	if l.err != nil {
		return ratelimit.Decision{}, l.err
	}
	return ratelimit.Decision{Allowed: !l.deny, Limit: 100, Remaining: 99, Backend: "flow"}, nil
}

type domainFlow struct {
	clock    *flowClock
	policy   *flowPolicy
	claims   *flowClaims
	store    *flowStore
	engine   *flowEngine
	factory  *flowFactory
	limiter  *flowLimiter
	config   sso.DomainConfig
	observer *sso.DomainObserver
	service  *sso.Service
	claim    organization.DomainClaim
	view     organization.View
	auth     organization.Authentication
	applied  int
}

func newDomainFlow(t *testing.T, https bool) *domainFlow {
	t.Helper()
	f := &domainFlow{clock: &flowClock{now: time.Date(2026, 10, 18, 12, 0, 1, 0, time.UTC)}}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind("global"), Tenant: bind("tenant"), User: bind("user"), Identifier: bind("identifier"), Credential: bind("credential"), SessionFamily: bind("family"), Session: bind("session"), Authorization: bind("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.Now()
	issued := now.Add(-time.Second)
	record, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "actor", Audience: "organization-test", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: issued, LastActivityAt: issued, Authentication: verifiedPasswordProof(issued)})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(&flowSessions{observation: session.SessionObservation{Session: record, Current: authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: f.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	f.claim = organization.DomainClaim{ID: "claim", OrganizationID: "org", TenantID: "tenant-a", Domain: "example.com", Version: 1, State: organization.DomainRequested}
	f.view = organization.View{
		Organization: organization.Organization{ID: "org", TenantID: "tenant-a", Slug: "example", Name: "Example", Version: 7, Active: true},
		Actor:        organization.Member{OrganizationID: "org", TenantID: "tenant-a", UserID: "actor", Role: organization.RoleOwner, Version: 1, AuthorizationVersion: 1, Active: true},
		DomainClaim:  f.claim,
	}
	f.policy = &flowPolicy{outcome: authorization.Allow, revision: 1}
	org, err := organization.NewService(sessions, &flowOwner{view: f.view}, f.policy, organization.Config{Clock: f.clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Domains: organization.DomainConfig{Version: 1, MaximumClaims: 20, EvidenceMaximumAge: time.Hour}, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	f.auth = organization.Authentication{TenantID: "tenant-a", Bearer: auth.NewBearerCredential(wire)}
	signer, err := capability.NewHMACSHA256Signer("domain-signing", bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.limiter = &flowLimiter{}
	rate, err := ratelimit.NewService(f.limiter)
	if err != nil {
		t.Fatal(err)
	}
	ratePolicy, err := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: "sso-domain", Revision: "1", Algorithm: ratelimit.TokenBucket, Capacity: 100, Period: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	f.config = sso.DomainConfig{Clock: f.clock, MaximumDuration: 4 * time.Second, ChallengeTTL: time.Hour, Issuer: "domain-issuer", Audience: "domain-observer", Signer: signer,
		Resolver: capability.ResolverFunc(func(context.Context, string, capability.Algorithm) (capability.ResolvedKey, error) {
			return capability.ResolvedKey{Issuer: "domain-issuer", Verifier: verifier}, nil
		}), Authorization: f.policy, PolicyVersion: 1, Rate: rate, RatePolicy: ratePolicy, ObservationCounters: &sso.DomainObservationCounters{}}
	f.store = &flowStore{states: map[sso.DomainChallengeKey]sso.DomainChallengeState{}}
	source := sso.DomainSourceDNS
	if https {
		source = sso.DomainSourceHTTPS
	}
	f.engine = &flowEngine{observe: func(_ context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
		at := f.clock.Now()
		return sso.NewDomainProofObservation(r, sso.DomainObservedMatch, at, at.Add(10*time.Minute), source)
	}}
	if https {
		f.observer, err = sso.NewHTTPSDomainObserver(f.config, f.store, f.engine)
	} else {
		f.observer, err = sso.NewDomainObserver(f.config, f.store, f.engine)
	}
	if err != nil {
		t.Fatal(err)
	}
	fa := &flowAuthority{org: org, auth: f.auth, observer: f.observer}
	fa.apply = func(c organization.DomainEvidenceCommand) (organization.DomainEvidenceResult, error) {
		f.applied++
		x, err := c.Command().Input()
		if err != nil {
			return organization.DomainEvidenceResult{}, err
		}
		return organization.DomainEvidenceResult{StoreResult: organization.StoreResult{OrganizationID: x.Organization.ID, Receipt: identity.CommandResult{Binding: x.Binding, Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{Operation: x.Operation.Descriptor()}}}, Proof: x.DomainProof}, nil
	}
	fa.recover = func(identity.CommandID) (organization.DomainEvidenceResult, error) {
		return organization.DomainEvidenceResult{}, errors.New("recovered")
	}
	fa.proof = func(key organization.DomainProofKey) (organization.DomainProof, error) {
		return organization.DomainProof{TenantID: key.TenantID, OrganizationID: key.OrganizationID, ClaimID: key.ClaimID, Domain: "example.com", ClaimVersion: 1, ProofVersion: 1}, nil
	}
	f.factory = &flowFactory{authority: fa}
	f.claims = &flowClaims{view: f.view}
	if https {
		f.service, err = sso.NewHTTPSService(f.config, f.claims, f.factory, f.store, f.auth, "127.0.0.1")
	} else {
		f.service, err = sso.NewService(f.config, f.claims, f.factory, f.store, f.auth, "127.0.0.1")
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *domainFlow) challenge(t *testing.T) sso.DomainChallengeResult {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.service.ChallengeDomain(t.Context(), sso.DomainChallengeRequest{OrganizationID: "org", ClaimID: "claim", CommandID: id, CorrelationID: "challenge"})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// verifiedPasswordProof fills the proof field by field: the go-authentication
// major version behind session.AuthenticationMetadata differs between the
// workspace and the root module alone, and both share these fields.
func verifiedPasswordProof(issued time.Time) session.AuthenticationMetadata {
	metadata := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}
	metadata.Proof.ID = "abcdefghijklmnopqrstuv"
	metadata.Proof.Tenant = "tenant-a"
	metadata.Proof.Subject = "actor"
	metadata.Proof.Method = "password"
	// No AssuranceSingleFactor constant is importable in both resolutions:
	// the workspace's session takes go-authentication/v3, the root module's
	// takes v2, and v2.1.0 no longer has Proof. Both majors number it 1 after
	// AssuranceUnspecified, and NewSession refuses an unknown assurance.
	metadata.Proof.Assurance = 1
	metadata.Proof.Purpose = "session-issue"
	metadata.Proof.Audience = "organization-test"
	metadata.Proof.IssuedAt = issued.Add(-time.Second)
	metadata.Proof.ExpiresAt = issued.Add(time.Minute)
	return metadata
}
