package sso_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestEnterpriseOAuthRegistrationSelectsClosedClientAuthentication(t *testing.T) {
	for _, method := range []sso.OAuthClientAuthentication{"", sso.OAuthClientSecretPost, sso.OAuthClientSecretBasic} {
		request := oauthRegistration(t)
		request.ClientAuthentication = method
		if err := request.Validate(); err != nil {
			t.Fatal("supported installed client authentication rejected", err)
		}
	}
	request := oauthRegistration(t)
	request.ClientAuthentication = "none"
	if err := request.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("public/unknown client authentication accepted", err)
	}
}
