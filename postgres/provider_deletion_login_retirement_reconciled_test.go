package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The reconciled basis accepts exactly the callback operation each protocol's
// command is built with, so a drift in that builder fails here instead of
// silently reopening the deletion liveness gap.
func TestReconciledProviderLoginMatchesBuiltCallbackOperation(t *testing.T) {
	for protocol, op := range map[string]identity.FeatureOperation{
		providerProtocolOIDC:   providerOIDCCallbackOperation(),
		providerProtocolOAuth2: kernel.SSOOAuth2SigninOperation(),
		providerProtocolSAML:   kernel.SSOSAMLSigninOperation(),
	} {
		if !reconciledCallbackOperation(protocol, op) {
			t.Fatal("the reconciled basis refused its own callback operation", protocol)
		}
		for other, foreign := range map[string]identity.FeatureOperation{
			providerProtocolOIDC: providerOIDCCallbackOperation(), providerProtocolOAuth2: kernel.SSOOAuth2SigninOperation(), providerProtocolSAML: kernel.SSOSAMLSigninOperation(),
		} {
			if other != protocol && reconciledCallbackOperation(protocol, foreign) {
				t.Fatal("the reconciled basis accepted another protocol's callback", protocol, other)
			}
		}
	}
	drifted := providerOIDCCallbackOperation()
	drifted.SchemaVersion++
	if reconciledCallbackOperation(providerProtocolOIDC, drifted) {
		t.Fatal("a drifted OIDC callback operation was accepted")
	}
}
