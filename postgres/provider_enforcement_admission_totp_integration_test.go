//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	proofauthentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The enforcement admission tests below run Observe for real against a
// password+TOTP owner session that is seeded, not issued by a real sign-in.
// go-identity has no public service that completes a password sign-in with
// TOTP into a stored cookie and CSRF synchronizer outside its reference
// composition: the password/TOTP completion owner is unfinished, and its
// session record encoder is unexported. So the fixture writes the canonical
// record at the pinned go-identity version itself, the same way
// orgFixture.seedSession writes single-factor sessions, and seeds the
// confirmed TOTP enrollment and factor authority the session reader checks.
// TestNativeEnforcementTOTPFixtureMatchesGoIdentityReader keeps that seed
// honest: it fails if go-identity's password/TOTP session reader stops
// admitting the seeded record.

const enforcementTOTPTenant identity.TenantID = "org-test-basic"

// enforcementTOTPFixture is an organization owned by "owner", who has one
// confirmed TOTP factor, with the session storage and MFA histories a
// password+TOTP session needs.
type enforcementTOTPFixture struct {
	f        *orgFixture
	factorID string
	csrfKey  session.CSRFKey
}

// totpSessionSeed places one seeded session on a timeline: the password
// primary at proofAt, TOTP completion at verifiedAt and the session's issue
// and last activity at stamp.
type totpSessionSeed struct {
	proofAt, verifiedAt, stamp time.Time
}

// seedAt is a session stamped at stamp after a password primary 2s and TOTP
// completion 1s before it, as a sign-in just completed on that clock.
func seedAt(stamp time.Time) totpSessionSeed {
	stamp = stamp.UTC().Truncate(time.Microsecond)
	return totpSessionSeed{proofAt: stamp.Add(-2 * time.Second), verifiedAt: stamp.Add(-time.Second), stamp: stamp}
}

// seededTOTPOwner is the owner's credentials for one seeded session.
type seededTOTPOwner struct {
	cookie session.Token
	csrf   session.CSRFToken
	mfa    session.MFAAuthenticationSpec
	csrfAt session.CSRFStateSpec
}

func newEnforcementTOTPFixture(t *testing.T) enforcementTOTPFixture {
	t.Helper()
	kernelHistory, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 310}, Version: 311}, Version: 312}, Version: 313}, Version: 314}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var kernelAdditions migrationList
	for _, migration := range kernelHistory {
		if migration.Version() >= 310 {
			kernelAdditions = append(kernelAdditions, migration)
		}
	}
	// The session record extensions in go-identity's own order up to password
	// MFA, then the MFA owner's factor storage.
	const schema = "organization_sessions"
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{enforcementTOTPTenant}, []identity.UserID{"owner"},
		kernelAdditions, organizationpg.CredentialAuthorityMigrationSource{Version: 315},
		sessionpg.CSRFMigrationSource{Schema: schema, Version: 316},
		sessionpg.OTPMigrationSource{Schema: schema, Version: 317},
		sessionpg.CredentialContinuationMigrationSource{Schema: schema, Version: 318},
		sessionpg.MagicLinkMigrationSource{Schema: schema, Version: 319},
		sessionpg.MFAMigrationSource{Schema: schema, Version: 320},
		sessionpg.PasswordMFAMigrationSource{Schema: schema, Version: 321},
		mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 322}, Version: 323}, Version: 324},
	)
	f.create(t, string(enforcementTOTPTenant))
	key, err := session.NewCSRFKey(1, bytes.Repeat([]byte{0x63}, 32))
	if err != nil {
		t.Fatal(err)
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// One confirmed TOTP enrollment at factor generation 1. The reader never
	// decrypts the secret, so its bytes are opaque.
	initialized, enabled := seedTOTPCommand(t, f, "identity.password.signup"), seedTOTPCommand(t, f, "identity.mfa.enable")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,'owner',1,1,$2,'identity.password.signup')`, string(enforcementTOTPTenant), initialized); err != nil {
		t.Fatal("seed the factor authority", err)
	}
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
VALUES($1,'owner',$2,2,1,1,'SHA1',6,30,1,'go-sso-tests',decode('01','hex'),$3,'identity.mfa.enable',$4,$5,$6)`,
		string(enforcementTOTPTenant), string(factor), enabled, created, created.Add(10*time.Minute), created.Add(time.Minute)); err != nil {
		t.Fatal("seed the confirmed TOTP enrollment", err)
	}
	return enforcementTOTPFixture{f: f, factorID: string(factor), csrfKey: key}
}

// seedTOTPCommand claims one command ID for purpose, as the MFA owner's rows
// reference their originating command.
func seedTOTPCommand(t *testing.T, f *orgFixture, purpose string) []byte {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,decode('01','hex'))`, raw, string(enforcementTOTPTenant), purpose, make([]byte, 32)); err != nil {
		t.Fatal("claim the command", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(enforcementTOTPTenant), purpose); err != nil {
		t.Fatal("record the command", err)
	}
	return raw
}

// seed writes one password+TOTP session for the owner on seed's timeline,
// with a CSRF synchronizer, in go-identity's canonical schema 12 record.
func (x enforcementTOTPFixture) seed(t *testing.T, name string, seed totpSessionSeed) seededTOTPOwner {
	t.Helper()
	f, tenant, user := x.f, enforcementTOTPTenant, identity.UserID("owner")
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: "organization-tests", TenantID: tenant}, user)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, family := "session-totp-"+name, "family-totp-"+name
	sk, err := sessionpg.SessionAuthorityKeys(tenant, user, family, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := authority.AuthorityScope{TenantID: authorization.TenantID(tenant), PolicyNamespace: "users", SubjectID: authorization.SubjectID(user)}.Key()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(tenant, user)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(k string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: k, Version: 1} }
	vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(keys.Global), Tenant: bind(keys.Tenant), User: bind(keys.User), Identifier: bind(keys.Identifier), Credential: bind(keys.Credential), SessionFamily: bind(sk.Family), Session: bind(sk.Session), Authorization: bind(policyKey),
		Factor: session.OptionalAuthorityBinding{Present: true, Binding: bind(factorKey)}})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := cookie.Digest(f.key, string(tenant))
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]identity.CommandID, 3)
	for i := range ids {
		if ids[i], err = identity.NewCommandID(); err != nil {
			t.Fatal(err)
		}
	}
	primary, completion, continuation := ids[0], ids[1], ids[2]
	metadata := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1,
		Proof: proofauthentication.Proof{ID: proofauthentication.ProofID(primary), Tenant: string(tenant), Subject: string(user), Method: "password", Assurance: proofauthentication.AssuranceSingleFactor,
			Purpose: session.PasswordMFAPrimaryPurpose, Audience: f.profile.Audience, IssuedAt: seed.proofAt, ExpiresAt: seed.proofAt.Add(3 * time.Minute)}}
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: completion, PrimaryCommandID: primary, ContinuationID: continuation, ContinuationScopeDigest: [32]byte{0x71},
		Method: "totp", FactorID: x.factorID, EnrollmentVersion: 1, FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: resolved, VerifiedAt: seed.verifiedAt, ValidUntil: seed.verifiedAt.Add(2 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(x.csrfKey, session.CSRFBinding{TenantID: tenant, SessionID: sessionID, SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	// go-identity's public constructor validates the whole record before it
	// is written.
	record, err := session.NewSessionWithPasswordMFAAndCSRF(session.SessionSpec{SessionID: sessionID, FamilyID: family, TenantID: tenant, UserID: user, Audience: f.profile.Audience,
		Version: 1, FamilyVersion: 1, Remember: remember, Authority: vector, Lookup: lookup, Authentication: metadata, IssuedAt: seed.stamp, LastActivityAt: seed.stamp}, factor, state)
	if err != nil {
		t.Fatal("go-identity rejected the seeded password+TOTP session", err)
	}
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authoritySpec, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	mfaSpec, err := record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	csrfSpec, err := record.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(seed.stamp)
	if err != nil {
		t.Fatal(err)
	}
	// Schema 12 is a verified password primary (1) with a CSRF synchronizer
	// (+1) and TOTP completion (+10), as go-identity's encoder numbers it.
	payload, err := json.Marshal(map[string]any{"Schema": 12, "SessionID": sessionID, "FamilyID": family, "TenantID": tenant, "UserID": user, "Audience": f.profile.Audience,
		"Version": uint64(1), "FamilyVersion": uint64(1), "Remember": resolved, "Authority": authoritySpec, "Lookup": lookup, "Authentication": spec.Authentication,
		"IssuedAt": seed.stamp, "LastActivityAt": seed.stamp, "CSRF": csrfSpec, "MFA": mfaSpec})
	if err != nil {
		t.Fatal(err)
	}
	const stored = "2006-01-02T15:04:05.000000000Z"
	if _, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO organization_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(tenant), family, string(user), seed.stamp.Format(stored)); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO organization_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',1,$5,$6,$7)`,
		string(tenant), sessionID, string(user), family, lookup.Sum[:], lifetime.ExpiresAt.UTC().Format(stored), payload); err != nil {
		t.Fatal("the session store's record checks rejected the seeded password+TOTP session", err)
	}
	return seededTOTPOwner{cookie: cookie, csrf: csrf, mfa: mfaSpec, csrfAt: csrfSpec}
}

// sessionConfig reads the fixture's sessions on app.
func (x enforcementTOTPFixture) sessionConfig(app clock.Clock) sessionpg.SessionServiceConfig {
	return sessionpg.SessionServiceConfig{
		Repository: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second}, Profile: x.f.profile,
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: x.f.profile.Audience, Clock: app,
			MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{x.f.key}},
	}
}

// read authenticates owner's cookie through go-identity's password/TOTP
// session reader on app, the reader enforcement admission composes.
func (x enforcementTOTPFixture) read(t *testing.T, app clock.Clock, owner seededTOTPOwner) session.GetResult {
	t.Helper()
	sessions, err := sessionpg.NewMFAPasswordSessionService(x.f.pool, x.sessionConfig(app))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, owner.cookie)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(x.f.ctx, session.GetRequest{TenantID: enforcementTOTPTenant, Credential: credential})
	if err != nil {
		t.Fatal("read the seeded session", err)
	}
	return read
}

// observe runs enforcement administrator admission on app for owner.
func (x enforcementTOTPFixture) observe(t *testing.T, app clock.Clock, owner seededTOTPOwner) (ssopg.EnforcementAdminAdmission, error) {
	t.Helper()
	service, err := ssopg.NewEnforcementAdminAdmissionService(x.f.pool, ssopg.EnforcementAdminAdmissionConfig{
		Session: x.sessionConfig(app), Authorization: allowEnforcementUpdate{}, PolicyVersion: 1,
		MaximumDuration: 4 * time.Second, MaximumTOTPAge: time.Minute, CSRFKeys: []session.CSRFKey{x.csrfKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service.Observe(x.f.ctx, ssopg.EnforcementAdminRequest{TenantID: enforcementTOTPTenant, OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Cookie: owner.cookie, CSRF: owner.csrf})
}

// requireAdmitted fails unless admission admitted the owner.
func requireAdmitted(t *testing.T, admission ssopg.EnforcementAdminAdmission, err error, why string) {
	t.Helper()
	if err != nil || admission.Actor() != "owner" || admission.ValidUntil().IsZero() {
		t.Fatalf("%s: admission refused the owner's password+TOTP session: actor=%q err=%v", why, admission.Actor(), err)
	}
}

// allowEnforcementUpdate is the policy owner: it allows exactly the decision
// admission asks for, for 10s.
type allowEnforcementUpdate struct{}

func (allowEnforcementUpdate) ObserveEnforcementUpdateAuthorization(_ context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision},
		ActorAuthorizationVersion: epoch, ValidUntil: d.Request.Environment.Time.Add(10 * time.Second)}, nil
}

// TestNativeEnforcementTOTPFixtureMatchesGoIdentityReader is the guard for
// the seeded session: go-identity's own password/TOTP session reader must
// authenticate it with its TOTP completion and CSRF synchronizer intact, and
// the single-factor reader must refuse it. If go-identity changes the
// canonical record, the store's checks or the reader, this fails here rather
// than leaving the admission tests passing against a stale fixture.
func TestNativeEnforcementTOTPFixtureMatchesGoIdentityReader(t *testing.T) {
	x := newEnforcementTOTPFixture(t)
	owner := x.seed(t, "guard", seedAt(time.Now()))
	read := x.read(t, clock.System{}, owner)
	if !read.Authenticated || read.Validate() != nil {
		t.Fatal("go-identity's password/TOTP session reader refused the seeded session")
	}
	mfa, err := read.Session.MFAAuthentication().Bindings()
	if err != nil || mfa != owner.mfa {
		t.Fatalf("the reader lost or changed the seeded TOTP completion: %v", err)
	}
	state, err := read.Session.CSRFState().Bindings()
	if err != nil || state != owner.csrfAt || read.Session.CSRFState().Check(state.Binding, owner.csrf, x.csrfKey) != nil {
		t.Fatalf("the reader lost or changed the seeded CSRF synchronizer: %v", err)
	}
	single, err := sessionpg.NewSessionService(x.f.pool, x.sessionConfig(clock.System{}))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, owner.cookie)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := single.Get(x.f.ctx, session.GetRequest{TenantID: enforcementTOTPTenant, Credential: credential}); err != nil || got.Authenticated {
		t.Fatal("the single-factor reader admitted the seeded password+TOTP session", err)
	}
	admission, err := x.observe(t, clock.System{}, owner)
	requireAdmitted(t, admission, err, "same clock")
}

// TestNativeEnforcementAdmissionAdmitsTOTPSessionWhileDatabaseTrails runs
// Observe on an application clock that the database clock trails by 80ms and
// by 2s. The owner's session is stamped either on the application clock, as
// a sign-in on this host stamps it, or on database time, as a sign-in whose
// stamps come from the database does. Both must be admitted.
func TestNativeEnforcementAdmissionAdmitsTOTPSessionWhileDatabaseTrails(t *testing.T) {
	x := newEnforcementTOTPFixture(t)
	for _, c := range []struct {
		name string
		lag  time.Duration
	}{{"database-trails-80ms", 80 * time.Millisecond}, {"database-trails-2s", 2 * time.Second}} {
		t.Run(c.name, func(t *testing.T) {
			app := appClockAhead{lag: c.lag}
			requireDatabaseClockSide(t, x.f, app, true)
			for _, stamp := range []struct {
				name string
				at   func() time.Time
			}{{"stamped-on-app-clock", app.Now}, {"stamped-on-database-time", func() time.Time { return databaseClock(t, x.f) }}} {
				owner := x.seed(t, c.name+"-"+stamp.name, seedAt(stamp.at()))
				admission, err := x.observe(t, app, owner)
				requireAdmitted(t, admission, err, stamp.name)
			}
		})
	}
}

// TestNativeEnforcementAdmissionRefusesTOTPSessionStampedBeyondTheLead stamps
// the owner's session identity.MaximumStampLead+2s ahead of the application
// clock, as a host whose clock leads too far would. Observe must refuse it
// with ErrForbidden. The same session observed on a clock 3s further ahead,
// so its stamp is inside the lead, is admitted: only the stamp lead refuses
// it, not membership, CSRF or the fixture.
//
// The refusal comes from the session read's ValidateAt, before the timing
// check: a session stamped beyond the lead of a clock does not authenticate
// on that clock, so no session reaches enforcementSessionTimely with a stamp
// beyond the lead. The test checks that too, so a reader that started
// accepting such a session would fail here and leave the lead to the timing
// check alone. TestNativeEnforcementAdmissionJudgesTOTPAgeAtTheSessionStamp
// covers what only the timing check refuses.
func TestNativeEnforcementAdmissionRefusesTOTPSessionStampedBeyondTheLead(t *testing.T) {
	x := newEnforcementTOTPFixture(t)
	app := appClockAhead{lag: 80 * time.Millisecond}
	owner := x.seed(t, "beyond-lead", seedAt(app.Now().Add(identity.MaximumStampLead+2*time.Second)))
	if read := x.read(t, app, owner); read.Authenticated && read.ValidateAt(app.Now()) == nil {
		t.Fatal("a session stamped beyond the lead authenticated on the application clock")
	}
	if _, err := x.observe(t, app, owner); !errors.Is(err, sso.ErrForbidden) {
		t.Fatalf("admission admitted a session stamped beyond the lead: %v", err)
	}
	inside := appClockAhead{lag: app.lag + 3*time.Second}
	if read := x.read(t, inside, owner); !read.Authenticated || read.ValidateAt(inside.Now()) != nil {
		t.Fatal("the session stamped inside the lead of the later clock did not authenticate on it")
	}
	admission, err := x.observe(t, inside, owner)
	requireAdmitted(t, admission, err, "stamp inside the lead")
}

// TestNativeEnforcementAdmissionJudgesTOTPAgeAtTheSessionStamp stamps the
// session 4s ahead of the application clock, inside identity.MaximumStampLead,
// with its TOTP completion 60.5s before the stamp. On the application clock
// the factor is only about 56.5s old, inside the one-minute factor age, and the
// session authenticates; at the session's stamp the factor is past it. Only
// enforcementSessionTimely judges the factor age at the latest stamp, so
// Observe must refuse it with ErrForbidden, and admit a factor completed 58s
// before the stamp.
func TestNativeEnforcementAdmissionJudgesTOTPAgeAtTheSessionStamp(t *testing.T) {
	x := newEnforcementTOTPFixture(t)
	app := appClockAhead{lag: 80 * time.Millisecond}
	timeline := func(age time.Duration) totpSessionSeed {
		stamp := app.Now().Add(4 * time.Second).UTC().Truncate(time.Microsecond)
		verified := stamp.Add(-age)
		return totpSessionSeed{proofAt: verified.Add(-time.Second), verifiedAt: verified, stamp: stamp}
	}
	stale := timeline(time.Minute + 500*time.Millisecond)
	owner := x.seed(t, "factor-age-at-stamp", stale)
	if read := x.read(t, app, owner); !read.Authenticated || read.ValidateAt(app.Now()) != nil {
		t.Fatal("the session stamped inside the lead did not authenticate on the application clock")
	}
	if !app.Now().Before(stale.verifiedAt.Add(time.Minute)) {
		t.Fatal("the factor was already past its age on the application clock")
	}
	if _, err := x.observe(t, app, owner); !errors.Is(err, sso.ErrForbidden) {
		t.Fatalf("admission admitted a factor past its age at the session's stamp: %v", err)
	}
	fresh := x.seed(t, "factor-age-inside", timeline(58*time.Second))
	admission, err := x.observe(t, app, fresh)
	requireAdmitted(t, admission, err, "factor inside its age at the stamp")
}
