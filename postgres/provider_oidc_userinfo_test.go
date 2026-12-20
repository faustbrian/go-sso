package postgres

import (
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestOIDCUserInfoOriginalPolicyCannotBeReplacedOrDropped(t *testing.T) {
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := policy.Spec()
	input := providerLoginStartInput{UserInfo: &spec}
	profile := StaticOIDCLoginProfile{UserInfo: policy}
	phase := &providerLoginPhase{service: &ProviderLoginService{profiles: map[providerLoginProfileKey]StaticOIDCLoginProfile{{}: profile}}}
	if !phase.matchesConfiguredStart(input) {
		t.Fatal("original trusted policy was not retained")
	}
	phase.service.profiles[providerLoginProfileKey{}] = StaticOIDCLoginProfile{}
	if phase.matchesConfiguredStart(input) {
		t.Fatal("today's disabled UserInfo replaced the original selected policy")
	}
	phase.service.profiles[providerLoginProfileKey{}] = profile
	input.UserInfo = nil
	if phase.matchesConfiguredStart(input) {
		t.Fatal("today's enabled UserInfo replaced an ID-token-only original")
	}
}

func TestOIDCUserInfoCannotFallBackToNativeIDTokenOnlyExchange(t *testing.T) {
	policy, _ := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	key := providerLoginProfileKey{}
	service := &ProviderLoginCompletionService{start: &ProviderLoginService{profiles: map[providerLoginProfileKey]StaticOIDCLoginProfile{key: {UserInfo: policy}}}}
	if selection, err := service.selectOIDCCallback(key, nil, ""); err == nil || selection != nil {
		t.Fatal("explicit UserInfo silently fell back to the native signed-token-only exchange")
	}
	service.start.profiles[key] = StaticOIDCLoginProfile{}
	if selection, err := service.selectOIDCCallback(key, nil, ""); err != nil || selection != nil {
		t.Fatal("zero policy changed the original native-only profile", err)
	}
}
