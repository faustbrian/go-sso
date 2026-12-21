package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

func TestOAuth2RoleSnapshotMappingPreservesConfidentialClientBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method oauth.ClientAuthentication
		valid  bool
	}{
		{"secret-post", oauth.ClientSecretPost, true},
		{"secret-basic", oauth.ClientSecretBasic, true},
		{"public", oauth.PublicClient, false},
		{"unknown", oauth.ClientAuthentication("unsupported"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection, configured, transport, now := oauth2RolePolicyFixture(t)
			transport.Profile.Profile.ClientAuthentication = tc.method
			_, err := newProviderOAuth2RoleSnapshotMapping(selection, configured, transport, oauth2RolePolicyClock{now})
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("selected role mapping changed supported client authentication", err)
			}
		})
	}
}
