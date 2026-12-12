package postgres

import (
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestOAuth2UpdateConfigurationRetainsIdentityAndDomains(t *testing.T) {
	old := providerOAuthConfiguration{
		AuthorizationEndpoint: "https://provider.example.com/authorize", TokenEndpoint: "https://provider.example.com/token", IdentityEndpoint: "https://provider.example.com/identity",
		Proof:   sso.IdentityProofPolicySpec{Version: 1, Issuer: "https://provider.example.com/Enterprise", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified},
		Mapping: sso.AttributeMappingSpec{Version: 2, SubjectClaim: "stable_id"}, Domains: []string{"example.com"},
	}
	plain, _ := json.Marshal(old)
	endpoint := func(path string) url.URL { return url.URL{Scheme: "https", Host: "updated.example.com", Path: path} }
	next := sso.StaticOAuth2ProviderConfiguration{AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity"), RevocationEndpoint: endpoint("/revoke")}
	mapping := sso.AttributeMappingSpec{Version: 3, SubjectClaim: "stable_id", DisplayNameClaim: "name"}
	encoded, err := updatedOAuthProviderConfiguration(plain, next, mapping, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	var got providerOAuthConfiguration
	if json.Unmarshal(encoded, &got) != nil || got.Proof != old.Proof || !reflect.DeepEqual(got.Domains, old.Domains) || got.Mapping != mapping || got.AuthorizationEndpoint != next.AuthorizationEndpoint.String() || got.TokenEndpoint != next.TokenEndpoint.String() || got.IdentityEndpoint != next.IdentityEndpoint.String() || got.RevocationEndpoint != next.RevocationEndpoint.String() {
		t.Fatal("OAuth update changed retained identity or omitted requested non-secret configuration")
	}
	for _, name := range []string{"subject", "mapping-version", "verified-email", "row-mapping", "row-domains", "noncanonical", "invalid-proof"} {
		t.Run(name, func(t *testing.T) {
			input, nextMapping, version, domains, want := plain, mapping, uint64(2), 1, sso.ErrInvalidInput
			switch name {
			case "subject":
				nextMapping.SubjectClaim = "other"
			case "mapping-version":
				nextMapping.Version = 4
			case "verified-email":
				nextMapping.EmailClaim, nextMapping.VerifiedEmailClaim = "email", "verified"
			case "row-mapping":
				version, want = 1, sso.ErrUnavailable
			case "row-domains":
				domains, want = 2, sso.ErrUnavailable
			case "noncanonical":
				input, want = append(append([]byte(nil), plain...), ' '), sso.ErrUnavailable
			case "invalid-proof":
				invalid := old
				invalid.Proof.SubjectKind = 0
				input, _ = json.Marshal(invalid)
				want = sso.ErrUnavailable
			}
			if result, err := updatedOAuthProviderConfiguration(input, next, nextMapping, version, domains); !errors.Is(err, want) || len(result) != 0 {
				t.Fatal("incompatible or unauthentic OAuth configuration produced a successor", name, err)
			}
		})
	}
}
