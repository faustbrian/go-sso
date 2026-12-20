package oidc

import (
	"testing"

	"github.com/faustbrian/go-sso"
)

func FuzzBoundedUserInfoDocument(f *testing.F) {
	for _, seed := range []string{`{"sub":"subject","email":"person@example.com"}`, `{"sub":"subject","sub":"subject"}`, `{"sub":"other"}`, `{"sub":"subject","email":{}}`, `{"sub":"subject","roles":true}`, `null`, `{"sub":"subject","email":null}`} {
		f.Add([]byte(seed))
	}
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil {
		f.Fatal(err)
	}
	service := &Service{cfg: Config{UserInfo: policy}, mapping: sso.AttributeMappingSpec{SubjectClaim: "sub", EmailClaim: "email"}}
	f.Fuzz(func(t *testing.T, document []byte) {
		if len(document) > maximumUserInfoBytes {
			return
		}
		observations, err := service.decodeUserInfo(document, "subject")
		if err != nil {
			return
		}
		if len(observations) > 1 {
			t.Fatal("closed projection admitted extra observations")
		}
		for name := range observations {
			if name != "email" {
				t.Fatal("unknown mapping escaped parser")
			}
		}
	})
}
