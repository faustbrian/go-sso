package postgres

import (
	"context"
	"errors"
	"slices"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	protocol "github.com/faustbrian/go-sso/oauth2"
)

var errOAuth2RoleSnapshotUnselected = errors.New("sso: selected OAuth role snapshot requires an aware callback")

// Reuse the published protocol owner through the original native custody port.
// Only selected profiles use this factory; no exchange or token engine lives here.
func newProviderOAuth2RoleSnapshotAdapter(c OAuth2ProtocolAdapterConfig) (sso.ProtocolAdapter, error) {
	return protocol.NewWithRoleSnapshot(protocol.Config{Transaction: c.Transaction, CredentialGeneration: c.CredentialGeneration,
		Profile: c.Profile, IdentityProof: c.IdentityProof, Mapping: c.Mapping, RoleClaimNames: slices.Clone(c.RoleClaimNames),
		Authorization: c.Authorization, CapabilityExpiresAt: c.CapabilityExpiresAt, Clock: c.Clock, HTTPClient: c.HTTPClient,
		Callback: &protocol.CallbackCustody{ObservedAt: c.ObservedAt, ValidUntil: c.ValidUntil, UseSecrets: c.UseSecrets,
			AcceptTokens: func(ctx context.Context, evidence protocol.CallbackEvidence, tokens oauth.TokenSet) (sso.TokenVersion, error) {
				return c.AcceptTokens(ctx, OAuth2ProtocolEvidence{Transaction: evidence.Transaction, Assertion: evidence.Assertion, ExpiresAt: evidence.ExpiresAt}, tokens)
			}}})
}
