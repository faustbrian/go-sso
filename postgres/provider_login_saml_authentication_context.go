package postgres

// The trusted verifier supplies an authenticated observation, not local MFA or
// strength authority. Recheck exact selection before replay/session effects so
// a missing observation cannot silently disable configured signed policy.
func matchesSAMLAuthenticationContext(required string, evidence SAMLVerifiedResponse) bool {
	return required == "" || evidence.AuthenticationContextClassRef == required
}
