package sso_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func newChallengeID(t *testing.T) identity.CommandID {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *domainFlow) challengeRequest(t *testing.T) sso.DomainChallengeRequest {
	return sso.DomainChallengeRequest{OrganizationID: "org", ClaimID: "claim", CommandID: newChallengeID(t), CorrelationID: "challenge"}
}

func (f *domainFlow) key() sso.DomainChallengeKey {
	return sso.DomainChallengeKey{TenantID: "tenant-a", OrganizationID: "org", ClaimID: "claim"}
}

type failingSigner struct{ capability.Signer }

func (failingSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("signer offline")
}

// Issuing a challenge refuses every input, claim, policy, rate, signing and
// store failure, and maps each to its public class without a challenge.
func TestDomainChallengeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *domainFlow) sso.DomainChallengeRequest
		want  error
	}{
		{"invalid command ID", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			r := f.challengeRequest(t)
			r.CommandID = "not-a-command"
			return r
		}, sso.ErrInvalidInput},
		{"claim read denied by the organization", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.err = organization.ErrForbidden
			return f.challengeRequest(t)
		}, sso.ErrForbidden},
		{"claim read invalid", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.err = organization.ErrInvalidInput
			return f.challengeRequest(t)
		}, sso.ErrInvalidInput},
		{"claim read conflicting", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.err = organization.ErrConflict
			return f.challengeRequest(t)
		}, sso.ErrConflict},
		{"claim read limited", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.err = organization.ErrLimit
			return f.challengeRequest(t)
		}, sso.ErrThrottled},
		{"claim read failing", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.err = errors.New("storage detail")
			return f.challengeRequest(t)
		}, sso.ErrUnavailable},
		{"member without a management role", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.view.Actor.Role = organization.RoleMember
			return f.challengeRequest(t)
		}, sso.ErrForbidden},
		{"claim no longer requested", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.view.DomainClaim.State = organization.DomainWithdrawn
			return f.challengeRequest(t)
		}, sso.ErrForbidden},
		{"policy failure", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.policy.err = errors.New("policy detail")
			return f.challengeRequest(t)
		}, sso.ErrUnavailable},
		{"policy denial", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.policy.outcome = authorization.Deny
			return f.challengeRequest(t)
		}, sso.ErrForbidden},
		{"TXT owner over 254 octets", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.view.DomainClaim.Domain = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 49) + ".com"
			return f.challengeRequest(t)
		}, sso.ErrInvalidInput},
		{"rate refused", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.limiter.deny = true
			return f.challengeRequest(t)
		}, sso.ErrThrottled},
		{"rate backend failing", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.limiter.err = errors.New("backend detail")
			return f.challengeRequest(t)
		}, sso.ErrUnavailable},
		{"rate key without a domain", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.claims.view.DomainClaim.Domain = ""
			return f.challengeRequest(t)
		}, sso.ErrInvalidInput},
		{"store failing", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.store.createErr = errors.New("store detail")
			return f.challengeRequest(t)
		}, sso.ErrUnavailable},
		{"store returning another actor's challenge", func(t *testing.T, f *domainFlow) sso.DomainChallengeRequest {
			f.store.replace = func(r sso.ChallengeRecord) sso.ChallengeRecord { r.ActorID = "other"; return r }
			return f.challengeRequest(t)
		}, sso.ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			request := tc.setup(t, f)
			result, err := f.service.ChallengeDomain(t.Context(), request)
			if !errors.Is(err, tc.want) || result.Request() != (sso.DomainProofRequest{}) {
				t.Fatal("unexpected challenge outcome", err)
			}
		})
	}
	f := newDomainFlow(t, false)
	config := f.config
	config.Signer = failingSigner{Signer: config.Signer}
	service, err := sso.NewService(config, f.claims, f.factory, f.store, f.auth, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChallengeDomain(t.Context(), f.challengeRequest(t)); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a failing signer issued a challenge", err)
	}
	var missing *sso.Service
	if _, err := missing.ChallengeDomain(t.Context(), f.challengeRequest(t)); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil service issued a challenge", err)
	}
}

type panickingClaims struct{}

func (panickingClaims) GetDomainClaim(context.Context, organization.DomainClaimReadRequest) (organization.View, error) {
	panic("claims detail")
}

// A panicking collaborator in any domain operation is unavailable, never a
// crash or its panic data.
func TestDomainOperationsRecoverPanics(t *testing.T) {
	f := newDomainFlow(t, false)
	result := f.challenge(t)
	service, err := sso.NewService(f.config, panickingClaims{}, f.factory, f.store, f.auth, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChallengeDomain(t.Context(), f.challengeRequest(t)); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a panicking claim reader crashed the challenge", err)
	}
	if _, err := service.VerifyDomain(t.Context(), result.Request()); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a panicking claim reader crashed verification", err)
	}
	f.engine.observe = func(context.Context, sso.DomainProofRequest) (sso.DomainProofObservation, error) {
		panic("engine detail")
	}
	if _, err := f.service.VerifyDomain(t.Context(), result.Request()); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a panicking engine crashed the observation", err)
	}
}

// Reloading a challenge refuses an invalid service, a refused claim or policy,
// a failing store and a challenge owned by another actor.
func TestDomainLoadRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*domainFlow)
		want  error
	}{
		{"claim refused", func(f *domainFlow) { f.claims.err = organization.ErrForbidden }, sso.ErrForbidden},
		{"policy denied", func(f *domainFlow) { f.policy.outcome = authorization.Deny }, sso.ErrForbidden},
		{"store failing", func(f *domainFlow) { f.store.loadErr = errors.New("store detail") }, sso.ErrUnavailable},
		{"another actor's challenge", func(f *domainFlow) {
			for key, state := range f.store.states {
				state.Challenge.ActorID = "other"
				f.store.states[key] = state
			}
		}, sso.ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			f.challenge(t)
			tc.setup(f)
			if request, err := f.service.LoadDomainRequest(t.Context(), f.key()); !errors.Is(err, tc.want) || request != (sso.DomainProofRequest{}) {
				t.Fatal("unexpected load outcome", err)
			}
		})
	}
	var missing *sso.Service
	if _, err := missing.LoadDomainRequest(t.Context(), sso.DomainChallengeKey{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil service loaded a challenge", err)
	}
}

// Verification refuses every changed input, claim, policy and owner failure;
// a failure to save the recovery scope or a missing receipt is reported as an
// unknown outcome, never as a rollback.
func TestDomainVerifyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *domainFlow)
		want  error
	}{
		{"store failing", func(_ *testing.T, f *domainFlow) { f.store.loadErr = errors.New("store detail") }, sso.ErrUnavailable},
		{"stored challenge replaced", func(_ *testing.T, f *domainFlow) {
			for key, state := range f.store.states {
				state.Challenge.CorrelationID = "replaced"
				f.store.states[key] = state
			}
		}, sso.ErrForbidden},
		{"claim refused", func(_ *testing.T, f *domainFlow) { f.claims.err = organization.ErrForbidden }, sso.ErrForbidden},
		{"claim changed", func(_ *testing.T, f *domainFlow) { f.claims.view.DomainClaim.Version = 2 }, sso.ErrForbidden},
		{"challenge expired", func(_ *testing.T, f *domainFlow) { f.clock.set(f.clock.Now().Add(2 * time.Hour)) }, sso.ErrForbidden},
		{"policy denied", func(_ *testing.T, f *domainFlow) { f.policy.outcome = authorization.Deny }, sso.ErrForbidden},
		{"evidence owner unavailable", func(_ *testing.T, f *domainFlow) { f.factory.err = errors.New("owner detail") }, sso.ErrUnavailable},
		{"evidence command not built", func(_ *testing.T, f *domainFlow) { f.factory.authority.unbuilt = true }, sso.ErrUnavailable},
		{"observation failing", func(_ *testing.T, f *domainFlow) {
			f.engine.observe = func(context.Context, sso.DomainProofRequest) (sso.DomainProofObservation, error) {
				return sso.DomainProofObservation{}, sso.ErrUnavailable
			}
		}, sso.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			result := f.challenge(t)
			tc.setup(t, f)
			out, err := f.service.VerifyDomain(t.Context(), result.Request())
			if !errors.Is(err, tc.want) || out.Proof != (organization.DomainProof{}) || f.applied != 0 {
				t.Fatal("unexpected verification outcome", err)
			}
		})
	}
	f := newDomainFlow(t, false)
	if _, err := f.service.VerifyDomain(t.Context(), sso.DomainProofRequest{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero request was verified", err)
	}
	for name, setup := range map[string]func(*domainFlow){
		"recovery save failing": func(f *domainFlow) { f.store.recoveryErr = errors.New("store detail") },
		"apply without a receipt": func(f *domainFlow) {
			f.factory.authority.apply = func(organization.DomainEvidenceCommand) (organization.DomainEvidenceResult, error) {
				return organization.DomainEvidenceResult{}, errors.New("lost response")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			result := f.challenge(t)
			setup(f)
			out, err := f.service.VerifyDomain(t.Context(), result.Request())
			var unknown identity.UnknownCommitError
			if !errors.As(err, &unknown) || unknown.CommandID != result.Request().CommandID() || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.Proof != (organization.DomainProof{}) {
				t.Fatal("an uncertain apply was not unknown", err, out.Receipt.Outcome)
			}
		})
	}
}

// Once a recovery scope is saved, verification and recovery consult only the
// original command's owner, after the same claim and policy checks.
func TestDomainRecovery(t *testing.T) {
	saved := func(t *testing.T) (*domainFlow, sso.DomainProofRequest) {
		f := newDomainFlow(t, false)
		result := f.challenge(t)
		f.store.recoveryErr = errors.New("lost")
		_, _ = f.service.VerifyDomain(t.Context(), result.Request())
		f.store.recoveryErr = nil
		f.engine.calls = 0
		for key, state := range f.store.states {
			state.Recovery = identity.CommandBinding{CommandID: result.Request().CommandID(), TenantID: "tenant-a"}
			f.store.states[key] = state
		}
		return f, result.Request()
	}
	f, request := saved(t)
	if _, err := f.service.VerifyDomain(t.Context(), request); err == nil || err.Error() != "recovered" || f.engine.calls != 0 {
		t.Fatal("verification after a saved scope did not recover", err)
	}
	if _, err := f.service.RecoverDomain(t.Context(), request); err == nil || err.Error() != "recovered" {
		t.Fatal("recovery did not consult the original owner", err)
	}
	for _, tc := range []struct {
		name  string
		setup func(*domainFlow)
		want  error
	}{
		{"claim refused", func(f *domainFlow) { f.claims.err = organization.ErrForbidden }, sso.ErrForbidden},
		{"another actor", func(f *domainFlow) { f.claims.view.Actor.UserID = "other" }, sso.ErrForbidden},
		{"policy denied", func(f *domainFlow) { f.policy.outcome = authorization.Deny }, sso.ErrForbidden},
		{"owner unavailable", func(f *domainFlow) { f.factory.err = errors.New("owner detail") }, sso.ErrUnavailable},
		{"recovery scope of another command", func(f *domainFlow) {
			for key, state := range f.store.states {
				state.Recovery.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
				f.store.states[key] = state
			}
		}, sso.ErrForbidden},
		{"store failing", func(f *domainFlow) { f.store.loadErr = errors.New("store detail") }, sso.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, request := saved(t)
			tc.setup(f)
			if _, err := f.service.RecoverDomain(t.Context(), request); !errors.Is(err, tc.want) {
				t.Fatal("unexpected recovery outcome", err)
			}
		})
	}
	var missing *sso.Service
	if _, err := missing.RecoverDomain(t.Context(), request); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil service recovered", err)
	}
}

// Reading current proof refuses a foreign tenant, a denied policy and an
// unavailable owner.
func TestDomainProofReadRefusals(t *testing.T) {
	f := newDomainFlow(t, false)
	key := organization.DomainProofKey{TenantID: "tenant-a", OrganizationID: "org", ClaimID: "claim", Domain: "example.com", ClaimVersion: 1, ProofVersion: 1}
	foreign := key
	foreign.TenantID = "tenant-b"
	if _, err := f.service.GetDomainProof(t.Context(), foreign); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a foreign tenant's proof was read", err)
	}
	f.policy.outcome = authorization.Deny
	if _, err := f.service.GetDomainProof(t.Context(), key); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a denied proof read succeeded", err)
	}
	f.policy.outcome = authorization.Allow
	f.factory.err = errors.New("owner detail")
	if _, err := f.service.GetDomainProof(t.Context(), key); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("a proof read through an unavailable owner succeeded", err)
	}
}

// The observer refuses a call outside a verification, maps its refusals onto
// the organization's error classes, and refuses a challenge it cannot
// authenticate, a stale digest, a rate refusal, a cancelled observation and
// an observation that does not match the original request.
func TestDomainObserverRefusals(t *testing.T) {
	f := newDomainFlow(t, false)
	f.challenge(t)
	if _, err := f.observer.ObserveDomain(t.Context(), f.claim); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an observation outside verification was made", err)
	}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := f.observer.ObserveDomain(nil, f.claim); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("a nil context was observed", err)
	}
	f.store.loadErr = sso.ErrConflict
	if _, err := f.observer.ObserveDomain(t.Context(), f.claim); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a store conflict was not an organization conflict", err)
	}
	f.store.loadErr = sso.ErrThrottled
	if _, err := f.observer.ObserveDomain(t.Context(), f.claim); !errors.Is(err, organization.ErrLimit) {
		t.Fatal("a store throttle was not an organization limit", err)
	}
	f.store.loadErr = errors.New("store detail")
	if _, err := f.observer.ObserveDomain(t.Context(), f.claim); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("a store failure was not organization-unavailable", err)
	}
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *domainFlow)
		want  error
	}{
		{"capability from another key", func(t *testing.T, f *domainFlow) {
			verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{0x11}, 32))
			if err != nil {
				t.Fatal(err)
			}
			config := f.config
			config.Resolver = capability.ResolverFunc(func(context.Context, string, capability.Algorithm) (capability.ResolvedKey, error) {
				return capability.ResolvedKey{Issuer: "domain-issuer", Verifier: verifier}, nil
			})
			observer, err := sso.NewDomainObserver(config, f.store, f.engine)
			if err != nil {
				t.Fatal(err)
			}
			f.factory.authority.observer = observer
		}, sso.ErrForbidden},
		{"rate refused at observation", func(_ *testing.T, f *domainFlow) { f.limiter.deny = true }, sso.ErrThrottled},
		{"observation of another class", func(_ *testing.T, f *domainFlow) {
			f.engine.observe = func(_ context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
				at := f.clock.Now()
				return sso.NewDomainProofObservation(r, sso.DomainObservedMismatch, at, at.Add(time.Minute), sso.DomainSourceDNS)
			}
		}, sso.ErrForbidden},
		{"caller cancelled during observation", func(_ *testing.T, f *domainFlow) {}, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDomainFlow(t, false)
			result := f.challenge(t)
			tc.setup(t, f)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.name == "caller cancelled during observation" {
				f.engine.observe = func(_ context.Context, r sso.DomainProofRequest) (sso.DomainProofObservation, error) {
					cancel()
					at := f.clock.Now()
					return sso.NewDomainProofObservation(r, sso.DomainObservedMatch, at, at.Add(time.Minute), sso.DomainSourceDNS)
				}
			}
			out, err := f.service.VerifyDomain(ctx, result.Request())
			if !errors.Is(err, tc.want) || out.Proof != (organization.DomainProof{}) || f.applied != 0 {
				t.Fatal("a refused observation produced proof", err)
			}
		})
	}
	t.Run("challenge digest replaced", func(t *testing.T) {
		f := newDomainFlow(t, false)
		f.store.replace = func(r sso.ChallengeRecord) sso.ChallengeRecord { r.ChallengeDigest = strings.Repeat("0", 64); return r }
		result := f.challenge(t)
		if out, err := f.service.VerifyDomain(t.Context(), result.Request()); !errors.Is(err, sso.ErrForbidden) || out.Proof != (organization.DomainProof{}) {
			t.Fatal("a challenge with a replaced digest was verified", err)
		}
	})
	t.Run("HTTPS challenge on a DNS observer", func(t *testing.T) {
		f := newDomainFlow(t, true)
		observer, err := sso.NewDomainObserver(f.config, f.store, f.engine)
		if err != nil {
			t.Fatal(err)
		}
		f.factory.authority.observer = observer
		result := f.challenge(t)
		if out, err := f.service.VerifyDomain(t.Context(), result.Request()); !errors.Is(err, sso.ErrForbidden) || out.Proof != (organization.DomainProof{}) {
			t.Fatal("a DNS observer verified an HTTPS challenge", err)
		}
	})
}

// Construction refuses every configuration and collaborator outside policy.
func TestDomainConstructorsRefuseInvalidConfiguration(t *testing.T) {
	f := newDomainFlow(t, false)
	for name, mutate := range map[string]func(*sso.DomainConfig){
		"no clock":            func(c *sso.DomainConfig) { c.Clock = nil },
		"zero duration":       func(c *sso.DomainConfig) { c.MaximumDuration = 0 },
		"short challenge TTL": func(c *sso.DomainConfig) { c.ChallengeTTL = time.Minute },
		"issuer with a space": func(c *sso.DomainConfig) { c.Issuer = "domain issuer" },
		"zero policy version": func(c *sso.DomainConfig) { c.PolicyVersion = 0 },
	} {
		config := f.config
		mutate(&config)
		if _, err := sso.NewDomainObserver(config, f.store, f.engine); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("an observer with", name, "was built", err)
		}
		if _, err := sso.NewHTTPSDomainObserver(config, f.store, f.engine); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("an HTTPS observer with", name, "was built", err)
		}
		if _, err := sso.NewHTTPSService(config, f.claims, f.factory, f.store, f.auth, "127.0.0.1"); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("a service with", name, "was built", err)
		}
	}
	if _, err := sso.NewService(f.config, f.claims, f.factory, f.store, f.auth, "127.000.000.001"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a noncanonical network address was accepted", err)
	}
	if _, err := sso.NewDomainObserver(f.config, nil, f.engine); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an observer without a store was built", err)
	}
}

// Challenge records refuse a changed state, version, method or purpose and a
// window over a day; observations refuse an unknown class; issued requests
// expose their own method, purpose and window.
func TestDomainRecordShapes(t *testing.T) {
	f := newDomainFlow(t, false)
	result := f.challenge(t)
	state, err := f.store.LoadDomainChallenge(t.Context(), f.key())
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*sso.ChallengeRecord){
		"withdrawn claim":   func(r *sso.ChallengeRecord) { r.Claim.State = organization.DomainWithdrawn },
		"window over a day": func(r *sso.ChallengeRecord) { r.ExpiresAt = r.IssuedAt.Add(25 * time.Hour) },
	} {
		record := state.Challenge
		mutate(&record)
		if record.Validate() == nil {
			t.Fatal("a challenge record with a", name, "validated")
		}
	}
	at := f.clock.Now()
	if _, err := sso.NewDomainProofObservation(result.Request(), sso.DomainObservationClass("bogus"), at, at.Add(time.Minute), sso.DomainSourceDNS); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an unknown observation class was built", err)
	}
	observation, err := sso.NewDomainProofObservation(result.Request(), sso.DomainObservedMatch, at, at.Add(time.Minute), sso.DomainSourceDNS)
	if err != nil || !observation.ObservedAt().Equal(at) || observation.Source() != sso.DomainSourceDNS {
		t.Fatal("an observation lost its time or source", err)
	}
	if result.Request().Purpose() == "" {
		t.Fatal("a challenge request had no purpose")
	}
	issued, err := sso.NewIssuedDomainProofRequest(sso.IssuedDomainProofSpec{
		Claim: f.claim, ActorID: "actor", CommandID: newChallengeID(t), Method: sso.DomainProofHTTPS,
		ChallengeDigest: strings.Repeat("a", 64), IssuedAt: at, ExpiresAt: at.Add(time.Hour), OwnershipVersion: 1, Generation: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if issued.Method() != sso.DomainProofHTTPS || issued.Purpose() == "" || !issued.IssuedAt().Equal(at) || !issued.ExpiresAt().Equal(at.Add(time.Hour)) {
		t.Fatal("an issued request lost its method, purpose or window")
	}
}
