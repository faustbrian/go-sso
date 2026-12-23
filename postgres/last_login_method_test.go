package postgres

import "testing"

// Every enterprise protocol records one organization-free method ID.
func TestLoginMethodNamesNoConnection(t *testing.T) {
	if LoginMethod != "sso" {
		t.Fatal("enterprise SSO method ID changed", LoginMethod)
	}
}
