package oauth2_test

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oauth2"
)

// lapsingClock reads at until lapse is called, then after. lapse(n) lets n
// more reads see at first.
type lapsingClock struct {
	mu        sync.Mutex
	at, after time.Time
	lapsed    bool
	afterNext int
}

func (c *lapsingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.afterNext > 0 {
		c.afterNext--
		if c.afterNext == 0 {
			c.lapsed = true
		}
		return c.at
	}
	if c.lapsed {
		return c.after
	}
	return c.at
}

func (c *lapsingClock) lapse(afterReads int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if afterReads == 0 {
		c.lapsed = true
		return
	}
	c.afterNext = afterReads
}

func fixtureNow(f *adapterFixture) time.Time { return f.config.Callback.ObservedAt.Add(time.Second) }

func complete(t *testing.T, f *adapterFixture) (sso.ProtocolAssertion, error) {
	t.Helper()
	svc, err := oauth2.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	return completeWith(t, f, svc)
}

func completeWith(t *testing.T, f *adapterFixture, svc *oauth2.Service) (sso.ProtocolAssertion, error) {
	t.Helper()
	body := f.body(f.config.Profile.Profile.Issuer)
	assertion, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: body, MaximumBytes: 4096})
	if body.closes != 1 {
		t.Fatal("the callback payload was not closed")
	}
	return assertion, err
}

func proofFor(t *testing.T, f *adapterFixture, kind sso.OAuthSubjectKind, email sso.OAuthEmailVerification) sso.IdentityProofPolicy {
	t.Helper()
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 2, Issuer: f.config.Profile.Profile.Issuer, SubjectKind: kind, EmailVerification: email})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func mappingFor(t *testing.T, email, verified, name string) sso.AttributeMapping {
	t.Helper()
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "stable_id", EmailClaim: email, VerifiedEmailClaim: verified, DisplayNameClaim: name})
	if err != nil {
		t.Fatal(err)
	}
	return mapping
}

// New refuses a missing clock, an identity proof that does not match the
// subject encoding or mapping, an invalid authorization, a role selection
// without role snapshots and a profile the wire provider would rebuild.
func TestNewRefusesUncompletableConfiguration(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *adapterFixture){
		"no clock": func(_ *testing.T, f *adapterFixture) { f.config.Clock = nil },
		"subject kind differs from encoding": func(t *testing.T, f *adapterFixture) {
			f.config.IdentityProof = proofFor(t, f, sso.OAuthSubjectPositiveInteger, sso.OAuthEmailBooleanClaim)
		},
		"unverified proof with a verification claim": func(t *testing.T, f *adapterFixture) {
			f.config.IdentityProof = proofFor(t, f, sso.OAuthSubjectString, sso.OAuthEmailUnverified)
		},
		"verification claim reused as the email": func(t *testing.T, f *adapterFixture) {
			f.config.Mapping = mappingFor(t, "mail", "mail", "nickname")
		},
		"invalid authorization state":   func(_ *testing.T, f *adapterFixture) { f.config.Authorization.State = "short" },
		"role claims without snapshots": func(_ *testing.T, f *adapterFixture) { f.config.RoleClaimNames = []string{"admin"} },
		// The wire provider keeps its own one-minute skew, so a profile with
		// another skew could never complete.
		"clock skew the wire provider replaces": func(_ *testing.T, f *adapterFixture) { f.config.Profile.Profile.ClockSkew = 0 },
	} {
		f := newAdapterFixture(t)
		mutate(t, f)
		if svc, err := oauth2.New(f.config); svc != nil || err == nil {
			t.Fatal(name, "was constructed")
		}
	}
	f := newAdapterFixtureForEncoding(t, oauth.OAuth2PositiveIntegerSubject)
	f.config.Mapping = mappingFor(t, "stable_id", "mail_verified", "")
	if svc, err := oauth2.New(f.config); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("an integer subject doubling as the email was constructed", err)
	}
}

// One claim mapped as both email and display name is observed once.
func TestCompleteObservesAClaimMappedTwiceOnce(t *testing.T) {
	f := newAdapterFixture(t)
	f.config.IdentityProof = proofFor(t, f, sso.OAuthSubjectString, sso.OAuthEmailUnverified)
	f.config.Mapping = mappingFor(t, "mail", "", "mail")
	assertion, err := complete(t, f)
	if err != nil || len(assertion.Attributes) != 1 {
		t.Fatal("a twice-mapped claim was not observed once", err, len(assertion.Attributes))
	}
	spec, err := assertion.Attributes[0].Spec()
	if err != nil || spec.Name != "mail" || spec.StringValue == nil || *spec.StringValue != "person@example.com" || spec.Verified {
		t.Fatal("the twice-mapped claim lost its value or gained verification", err)
	}
}

// Start refuses a nil context, a foreign transaction, an expired capability,
// a cancelled caller and a capability that closes while rendering.
func TestStartRefusals(t *testing.T) {
	f := newAdapterFixture(t)
	now := fixtureNow(f)
	clock := &lapsingClock{at: now, after: f.config.CapabilityExpiresAt}
	f.config.Clock = clock
	svc, err := oauth2.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	command := authorization(f.config.Transaction)
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := svc.Start(nil, command); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context started", err)
	}
	foreign := command
	foreign.Transaction.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	if _, err := svc.Start(t.Context(), foreign); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a foreign transaction started", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := svc.Start(ctx, command); err == nil || result.Redirect.String() != "" {
		t.Fatal("a cancelled caller started")
	}
	clock.lapse(1)
	if result, err := svc.Start(t.Context(), command); !errors.Is(err, sso.ErrInvalidInput) || result.Redirect.String() != "" {
		t.Fatal("a redirect outlived its capability", err)
	}
	if result, err := svc.Start(t.Context(), command); !errors.Is(err, sso.ErrForbidden) || result.Redirect.String() != "" {
		t.Fatal("an expired capability started", err)
	}
}

type cancellingQuery struct {
	*strings.Reader
	cancel context.CancelFunc
}

func (q cancellingQuery) Read(p []byte) (int, error) { q.cancel(); return q.Reader.Read(p) }
func (cancellingQuery) Close() error                 { return nil }

// Complete refuses a missing payload, a nil context, a foreign transaction,
// an unconfigured service, a zero byte budget, a lapsed admission and a
// caller cancelled while reading, all before any secret is borrowed.
func TestCompleteRefusesBeforeSecrets(t *testing.T) {
	f := newAdapterFixture(t)
	clock := &lapsingClock{at: fixtureNow(f), after: f.config.Callback.ValidUntil}
	f.config.Clock = clock
	svc, err := oauth2.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	tx := f.config.Transaction
	if _, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: tx}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing payload completed", err)
	}
	foreign := tx
	foreign.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	for name, call := range map[string]func(*countedBody) error{
		"nil context": func(b *countedBody) error {
			//glippy:ignore nil-context -- a nil context is the refusal under test
			_, err := svc.Complete(nil, sso.ProtocolCallback{Transaction: tx, Payload: b, MaximumBytes: 4096})
			return err
		},
		"foreign transaction": func(b *countedBody) error {
			_, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: foreign, Payload: b, MaximumBytes: 4096})
			return err
		},
		"unconfigured service": func(b *countedBody) error {
			_, err := (&oauth2.Service{}).Complete(t.Context(), sso.ProtocolCallback{Transaction: tx, Payload: b, MaximumBytes: 4096})
			return err
		},
	} {
		body := f.body(f.config.Profile.Profile.Issuer)
		if err := call(body); !errors.Is(err, sso.ErrInvalidInput) || body.closes != 1 {
			t.Fatal(name, "completed or leaked its payload", err)
		}
	}
	body := f.body(f.config.Profile.Profile.Issuer)
	if _, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: tx, Payload: body, MaximumBytes: 0}); !errors.Is(err, sso.ErrInvalidInput) || body.closes != 1 {
		t.Fatal("a zero byte budget was read", err)
	}
	clock.lapse(0)
	if _, err := oauth2.New(f.config); err == nil {
		t.Fatal("a lapsed clock constructed a service")
	}
	if _, err := completeWith(t, f, svc); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a lapsed admission completed", err)
	}
	f = newAdapterFixture(t)
	if svc, err = oauth2.New(f.config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	payload := cancellingQuery{Reader: strings.NewReader(fmt.Sprintf("state=%s&code=example-code&iss=%s", f.config.Authorization.State, f.config.Profile.Profile.Issuer)), cancel: cancel}
	if _, err := svc.Complete(ctx, sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: payload, MaximumBytes: 4096}); !errors.Is(err, context.Canceled) {
		t.Fatal("a callback read after cancellation completed", err)
	}
	if f.borrows.Load() != 0 || f.posts.Load() != 0 {
		t.Fatal("a refused completion borrowed secrets or exchanged")
	}
}

// The secret borrower's contract: an exchange that ran is unsettled when the
// borrower lends twice or fails afterward; a borrower that never lends is
// unavailable; a malformed verifier, an unbuildable provider or a lapsed
// admission refuses before the exchange.
func TestExchangeHonorsTheSecretBorrowerContract(t *testing.T) {
	type borrower = func(context.Context, func([]byte, []byte) error) error
	verifier := []byte(strings.Repeat("A", 43))
	for _, tc := range []struct {
		name   string
		borrow func(*lapsingClock) borrower
		want   error
		posts  int32
	}{
		{"lends twice", func(*lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				if err := use([]byte("test-client-only"), verifier); err != nil {
					return err
				}
				if err := use([]byte("test-client-only"), verifier); !errors.Is(err, sso.ErrConflict) {
					return fmt.Errorf("a second lend was accepted: %w", err)
				}
				return nil
			}
		}, oauth2.ErrExchangeUnsettled, 1},
		{"fails after the exchange", func(*lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				if err := use([]byte("test-client-only"), verifier); err != nil {
					return err
				}
				return errors.New("custody write failed")
			}
		}, oauth2.ErrExchangeUnsettled, 1},
		{"never lends", func(*lapsingClock) borrower {
			return func(context.Context, func([]byte, []byte) error) error { return nil }
		}, sso.ErrUnavailable, 0},
		{"malformed verifier", func(*lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				return use([]byte("test-client-only"), []byte("short"))
			}
		}, nil, 0},
		{"provider cannot be built", func(*lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error { return use(nil, verifier) }
		}, nil, 0},
		{"admission lapses before lending", func(clock *lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				clock.lapse(0)
				return use([]byte("test-client-only"), verifier)
			}
		}, sso.ErrForbidden, 0},
		{"admission lapses while the provider is built", func(clock *lapsingClock) borrower {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				clock.lapse(1)
				return use([]byte("test-client-only"), verifier)
			}
		}, sso.ErrForbidden, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdapterFixture(t)
			clock := &lapsingClock{at: fixtureNow(f), after: f.config.Callback.ValidUntil}
			f.config.Clock = clock
			f.config.Callback.UseSecrets = tc.borrow(clock)
			assertion, err := complete(t, f)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || tc.want == nil && errors.Is(err, oauth2.ErrExchangeUnsettled) {
				t.Fatal("unexpected borrower outcome", err)
			}
			if assertion.ProviderSubject != "" || f.posts.Load() != tc.posts || f.handoffs.Load() != 0 {
				t.Fatal("a broken borrower produced identity, exchanged unexpectedly or reached token handoff", f.posts.Load())
			}
		})
	}
}

// An exchange whose custody lapses before the handoff is unsettled.
func TestCompleteRefusesAfterCustodyLapses(t *testing.T) {
	f := newAdapterFixture(t)
	clock := &lapsingClock{at: fixtureNow(f), after: f.config.Callback.ValidUntil}
	f.config.Clock = clock
	original := f.config.Callback.UseSecrets
	f.config.Callback.UseSecrets = func(ctx context.Context, use func([]byte, []byte) error) error {
		err := original(ctx, use)
		clock.lapse(0)
		return err
	}
	assertion, err := complete(t, f)
	if !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 1 || f.handoffs.Load() != 0 {
		t.Fatal("a lapsed custody reached the token sink", err)
	}
}

// An identity value the native attribute contract refuses leaves the
// exchange unsettled.
func TestCompleteRefusesAnUnrepresentableIdentityValue(t *testing.T) {
	f := newAdapterFixture(t)
	f.identityBody = `{"stable_id":"subject-9","mail":"person@example.com","mail_verified":true,"nickname":"display\u0000name"}`
	assertion, err := complete(t, f)
	if !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 1 || f.handoffs.Load() != 0 {
		t.Fatal("an unrepresentable identity value reached the token sink", err)
	}
}

// Evidence expires at the callback cutoff when it precedes the identity proof.
func TestCompleteBoundsEvidenceByTheEarlierCutoff(t *testing.T) {
	f := newAdapterFixture(t)
	f.config.Callback.ValidUntil = fixtureNow(f).Add(5 * time.Second)
	if _, err := complete(t, f); err != nil || !f.evidence.ExpiresAt.Equal(f.config.Callback.ValidUntil) {
		t.Fatal("evidence outlived the callback cutoff", err, f.evidence.ExpiresAt)
	}
}

// The durable token version returned by the sink must be the original
// tenant's, command's, generation's, subject's, organization's and provider's.
func TestHandoffBindsTheDurableTokenVersion(t *testing.T) {
	spec := sso.TokenVersionSpec{
		TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ProviderSubject: "subject-9",
		CommandID: "AgICAgICAgICAgICAgICAg", CredentialGeneration: 3, Version: 1, Purpose: sso.EnterpriseTokenPurpose,
	}
	for name, mutate := range map[string]func(*sso.TokenVersionSpec){
		"bound":              func(*sso.TokenVersionSpec) {},
		"foreign tenant":     func(s *sso.TokenVersionSpec) { s.TenantID = "other-tenant" },
		"foreign command":    func(s *sso.TokenVersionSpec) { s.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"foreign generation": func(s *sso.TokenVersionSpec) { s.CredentialGeneration = 4 },
		"foreign subject":    func(s *sso.TokenVersionSpec) { s.ProviderSubject = "other-subject" },
		"foreign org":        func(s *sso.TokenVersionSpec) { s.OrganizationID = "other-org" },
		"foreign provider":   func(s *sso.TokenVersionSpec) { s.ProviderID = "other-provider" },
	} {
		t.Run(name, func(t *testing.T) {
			s := spec
			mutate(&s)
			reference, err := sso.NewTokenVersion(s)
			if err != nil {
				t.Fatal(err)
			}
			f := newAdapterFixture(t)
			f.config.Callback.AcceptTokens = func(context.Context, oauth2.CallbackEvidence, oauth.TokenSet) (sso.TokenVersion, error) {
				f.handoffs.Add(1)
				return reference, nil
			}
			assertion, err := complete(t, f)
			if name == "bound" {
				if err != nil || assertion.TokenReference != reference {
					t.Fatal("the bound token version was not referenced", err)
				}
				return
			}
			if !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" {
				t.Fatal("a foreign token version was referenced", err)
			}
		})
	}
}

func roleSnapshotFixture(t *testing.T, age time.Duration) *adapterFixture {
	t.Helper()
	f := newAdapterFixture(t)
	role, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: "roles_updated_at", MaximumAge: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 2, Issuer: f.config.Profile.Profile.Issuer, SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim, RoleSnapshot: role})
	if err != nil {
		t.Fatal(err)
	}
	f.config.IdentityProof = proof
	f.identityBody = `{"stable_id":"subject-9","mail":"person@example.com","mail_verified":true,"nickname":null,"roles_updated_at":` + strconv.FormatInt(fixtureNow(f).Add(-age).Unix(), 10) + `}`
	return f
}

// A role-snapshot service refuses construction without a clock or with a
// profile the wire provider would rebuild, and refuses a snapshot older than
// its maximum age without a token handoff.
func TestRoleSnapshotRefusals(t *testing.T) {
	f := roleSnapshotFixture(t, 2*time.Second)
	f.config.Clock = nil
	if svc, err := oauth2.NewWithRoleSnapshot(f.config); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a role-snapshot service without a clock was constructed", err)
	}
	f = roleSnapshotFixture(t, 2*time.Second)
	f.config.Profile.Profile.ClockSkew = 0
	if svc, err := oauth2.NewWithRoleSnapshot(f.config); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a role-snapshot profile the wire provider would rebuild was constructed", err)
	}
	f = roleSnapshotFixture(t, time.Minute)
	svc, err := oauth2.NewWithRoleSnapshot(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if assertion, err := completeWith(t, f, svc); err == nil || assertion.ProviderSubject != "" || f.handoffs.Load() != 0 {
		t.Fatal("a stale role snapshot completed", err)
	}
}

// A snapshot that ages out after the exchange but before the handoff leaves
// the exchange unsettled.
func TestRoleSnapshotAgingOutBeforeTheHandoffIsUnsettled(t *testing.T) {
	f := roleSnapshotFixture(t, 15*time.Second)
	clock := &lapsingClock{at: fixtureNow(f), after: fixtureNow(f).Add(6 * time.Second)}
	f.config.Clock = clock
	original := f.config.Callback.UseSecrets
	f.config.Callback.UseSecrets = func(ctx context.Context, use func([]byte, []byte) error) error {
		err := original(ctx, use)
		clock.lapse(0)
		return err
	}
	svc, err := oauth2.NewWithRoleSnapshot(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if assertion, err := completeWith(t, f, svc); !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 1 || f.handoffs.Load() != 0 {
		t.Fatal("an aged-out role snapshot reached the token sink", err)
	}
}

// The wire owner stamps the snapshot observation with the wall clock. A clock
// that steps back below that stamp, though still inside the callback window,
// makes the snapshot not yet valid at the handoff, which is unsettled.
func TestRoleSnapshotRefusedAfterABackwardClockStep(t *testing.T) {
	f := roleSnapshotFixture(t, 2*time.Second)
	clock := &lapsingClock{at: fixtureNow(f), after: fixtureNow(f).Add(-500 * time.Millisecond)}
	f.config.Clock = clock
	original := f.config.Callback.UseSecrets
	f.config.Callback.UseSecrets = func(ctx context.Context, use func([]byte, []byte) error) error {
		err := original(ctx, use)
		clock.lapse(0)
		return err
	}
	svc, err := oauth2.NewWithRoleSnapshot(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if assertion, err := completeWith(t, f, svc); !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 1 || f.handoffs.Load() != 0 {
		t.Fatal("a snapshot observed after the handoff time reached the token sink", err)
	}
}

// A role-snapshot service completes through the wire owner's opaque evidence,
// keeping the provider's snapshot time.
func TestRoleSnapshotCompletionCarriesTheProviderSnapshot(t *testing.T) {
	f := newAdapterFixture(t)
	now := fixtureNow(f)
	role, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: "roles_updated_at", MaximumAge: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 2, Issuer: f.config.Profile.Profile.Issuer, SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim, RoleSnapshot: role})
	if err != nil {
		t.Fatal(err)
	}
	f.config.IdentityProof = proof
	snapshot := now.Add(-2 * time.Second)
	f.identityBody = `{"stable_id":"subject-9","mail":"person@example.com","mail_verified":true,"nickname":null,"roles_updated_at":` + strconv.FormatInt(snapshot.Unix(), 10) + `}`
	svc, err := oauth2.NewWithRoleSnapshot(f.config)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := completeWith(t, f, svc)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := assertion.RoleSnapshot.SnapshotAt(); err != nil || !at.Equal(snapshot) {
		t.Fatal("the provider snapshot time was not carried", at, err)
	}
}

// The configuration and service never reach logs or encodings.
func TestServiceDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{oauth2.Config{}, oauth2.Service{}} {
		if text := fmt.Sprintf("%v %+v", value, value); strings.Count(text, "(redacted)") != 2 {
			t.Fatal("a format was not redacted", text)
		}
		if text := value.(slog.LogValuer).LogValue().String(); !strings.HasSuffix(text, "(redacted)") {
			t.Fatal("a log value was not redacted", text)
		}
		if data, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a text encoding was produced", err)
		}
		if data, err := value.(interface{ MarshalJSON() ([]byte, error) }).MarshalJSON(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a JSON encoding was produced", err)
		}
	}
}
