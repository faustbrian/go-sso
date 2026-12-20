package postgres

import (
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
)

func TestSharedEnterpriseGrantProfileRetainsExplicitBasicAndPostMethods(t *testing.T) {
	selected := StaticOAuth2LoginProfile{OrganizationID: "org", ProviderID: "provider", Domain: "enterprise.example", ClientID: "client", ProtocolRedirectURI: "https://identity.example/callback", ProviderVersion: 3, CredentialGeneration: 2, MappingVersion: 1, Scopes: []string{"profile"}}
	namespace, err := SSOOAuth2AccountProviderNamespace(selected.OrganizationID, selected.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	binding := providerLoginStoredTokenBinding{Organization: string(selected.OrganizationID), Provider: string(selected.ProviderID), ProviderVersion: 3, CredentialGeneration: 2, MappingVersion: 1, RequestedScopes: []string{"profile"}, Account: providerLoginStoredTokenAccount{TenantID: "tenant", Provider: namespace, Issuer: "https://issuer.example", Subject: "original-subject"}}
	transport := StaticOAuth2CompletionProfile{OrganizationID: selected.OrganizationID, ProviderID: selected.ProviderID, Profile: oauth.OAuth2UserInfoProfile{Profile: oauth.ProviderProfile{ID: strings.ReplaceAll(namespace, ".", "-"), Version: 3, Issuer: binding.Account.Issuer, AuthorizationEndpoint: "https://issuer.example/authorize", ClientID: selected.ClientID, RedirectURI: selected.ProtocolRedirectURI, Scopes: []string{"profile"}}}}
	for _, method := range []oauth.ClientAuthentication{oauth.ClientSecretPost, oauth.ClientSecretBasic} {
		transport.Profile.Profile.ClientAuthentication = method
		original, err := providerGrantRevocationProfileInput(binding, selected, transport)
		if err != nil || original.Generation != binding.CredentialGeneration || original.ProviderID != selected.ProviderID || original.Issuer != binding.Account.Issuer || original.ClientID != selected.ClientID {
			t.Fatal("existing installed shared grant method changed or was refused", method, err)
		}
	}
	transport.Profile.Profile.ClientAuthentication = oauth.PublicClient
	if _, err := providerGrantRevocationProfileInput(binding, selected, transport); err == nil {
		t.Fatal("unsupported method entered shared grant custody")
	}
	transport.Profile.Profile.ClientAuthentication = oauth.ClientSecretBasic
	transport.Profile.Profile.ClientID = "other-client"
	if _, err := providerGrantRevocationProfileInput(binding, selected, transport); err == nil {
		t.Fatal("foreign client entered original grant custody")
	}
}
