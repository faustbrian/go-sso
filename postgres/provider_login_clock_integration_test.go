//go:build integration

package postgres_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// TestNativeLoginMemberStampsTolerateTrailingDatabaseClock covers the member
// login start session check and the member callback admission and membership
// checks when the database clock trails the application clock.
func TestNativeLoginMemberStampsTolerateTrailingDatabaseClock(t *testing.T) {
	f, _, _ := newProviderFixtureForTenant(t, "org-test-basic", false)
	app := appClockAhead{lag: 100 * time.Millisecond}
	sessions := trailingClockSessions(t, f, app)
	auth := f.auth("org-test-basic", "owner")
	token, err := session.ParseToken(auth.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(f.ctx, session.GetRequest{TenantID: auth.TenantID, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("observe the seeded member session", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	query := organization.CredentialAuthorityQuery{TenantID: auth.TenantID, OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ActorID: "owner"}
	membership, err := repository.ObserveCredentialAuthority(f.ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	var databaseNow time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	if read.ValidateAt(databaseNow) == nil {
		t.Fatal("the fixture's database clock does not trail the session's application clock")
	}
	if !ssopg.ProviderLoginMemberSessionValidForTest(app, read) {
		t.Fatal("a database clock trailing the application clock denied the member login start")
	}
	if !ssopg.MemberCallbackStampsValidForTest(read, membership, query, app.Now()) {
		t.Fatal("a database clock trailing the application clock refused the member callback")
	}
	if ssopg.MemberCallbackStampsValidForTest(read, membership, query, membership.VerifiedAt.Add(-time.Microsecond)) {
		t.Fatal("a membership observed after the application clock was accepted")
	}
	if ssopg.ProviderLoginMemberSessionValidForTest(appClockAhead{lag: time.Hour}, read) {
		t.Fatal("a member session past its validity was accepted")
	}
}
