//go:build integration

package postgres

import (
	"time"

	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ProviderLoginMemberSessionValidForTest revalidates a member's session read
// as login start does, with routerClock as the router's application clock.
func ProviderLoginMemberSessionValidForTest(routerClock clock.Clock, read session.GetResult) bool {
	p := &providerLoginPhase{service: &ProviderLoginService{router: &ProviderRouter{config: ProviderRouterConfig{Clock: routerClock}}},
		member: &providerLoginMemberAdmission{observed: read}}
	return p.memberSessionValid()
}

// MemberCallbackStampsValidForTest revalidates a member callback's session
// admission and membership at appNow, as the callback does.
func MemberCallbackStampsValidForTest(read session.GetResult, membership organization.CredentialAuthorityObservation, query organization.CredentialAuthorityQuery, appNow time.Time) bool {
	return memberCallbackStampsValid(read, membership, query, appNow)
}
