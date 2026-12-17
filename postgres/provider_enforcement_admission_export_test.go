//go:build integration

package postgres

import (
	"time"

	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// EnforcementEvidenceForTest is admitted enforcement evidence: a session read
// and an organization observation evaluated on an application clock.
type EnforcementEvidenceForTest struct {
	Clock               clock.Clock
	Session             session.GetResult
	Member              organization.CredentialAuthorityObservation
	Evaluated, Deadline time.Time
}

func (e EnforcementEvidenceForTest) evidence(purpose enforcementAdminPurpose) *enforcementAdminEvidence {
	return &enforcementAdminEvidence{owner: &EnforcementAdminAdmissionService{clock: e.Clock}, purpose: purpose,
		session: e.Session, organization: e.Member, evaluated: e.Evaluated, until: e.Deadline}
}

// ValidAtDatabaseForTest revalidates enforcement update evidence at
// databaseNow, as enforcement update and deactivation Work do.
func (e EnforcementEvidenceForTest) ValidAtDatabaseForTest(databaseNow time.Time) bool {
	return e.evidence(observeEnforcementUpdate).validAtDatabase(databaseNow)
}

// BreakGlassIssueTimelyForTest revalidates break-glass issue evidence and its
// intent's IssuedAt at databaseNow, as break-glass issue Work does.
func (e EnforcementEvidenceForTest) BreakGlassIssueTimelyForTest(issuedAt, databaseNow time.Time) bool {
	return breakGlassIssueTimely(e.evidence(observeBreakGlassIssue), issuedAt, databaseNow)
}

// EnforcementActivationTimelyForTest revalidates activation evidence and a
// route observed on routeClock at databaseNow, as enforcement activation Work
// does.
func (e EnforcementEvidenceForTest) EnforcementActivationTimelyForTest(routeClock clock.Clock, route sso.DomainRouteBinding, databaseNow time.Time) bool {
	return enforcementActivationTimely(e.evidence(observeEnforcementUpdate), e.evidence(observeBreakGlassIssue), routeClock, route, e.Member, databaseNow)
}
