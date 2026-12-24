package postgres

import "time"

// ShortenSAMLLogoutRequestLifeForTest returns a copy of the redirect service
// whose new outbound requests expire after life, which must be shorter than
// the production window.
func ShortenSAMLLogoutRequestLifeForTest(s *ProviderSAMLLogoutRedirectService, life time.Duration) *ProviderSAMLLogoutRedirectService {
	if s == nil || life <= 0 || life >= samlLogoutRequestLife {
		panic("invalid test logout request life")
	}
	out := *s
	out.requestLife = life
	return &out
}
