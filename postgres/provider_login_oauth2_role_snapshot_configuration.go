package postgres

import (
	"encoding/json"
	"time"

	"github.com/faustbrian/go-sso"
)

// Root policy values deliberately refuse implicit JSON. This private codec is
// the existing encrypted provider-configuration owner's explicit scalar wire,
// not another proof or authority. Keep legacy field order and absent selection
// byte-for-byte unchanged for installed configuration and intent fingerprints.
type providerOAuthConfigurationWire struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	IdentityEndpoint      string
	RevocationEndpoint    string
	ClientAuthentication  sso.OAuthClientAuthentication `json:",omitempty"`
	Proof                 providerOAuthProofWire
	Mapping               sso.AttributeMappingSpec
	Domains               []string
}

type providerOAuthProofWire struct {
	Version           uint64
	Issuer            string
	SubjectKind       sso.OAuthSubjectKind
	EmailVerification sso.OAuthEmailVerification
	RoleSnapshot      *providerOAuthRoleSnapshotPolicyWire `json:",omitempty"`
}

type providerOAuthRoleSnapshotPolicyWire struct {
	EndpointContractID string
	SnapshotClaim      string
	MaximumAge         time.Duration
}

func (c providerOAuthConfiguration) MarshalJSON() ([]byte, error) {
	proof, err := providerOAuthProofToWire(c.Proof)
	if err != nil {
		return nil, err
	}
	return json.Marshal(providerOAuthConfigurationWire{
		AuthorizationEndpoint: c.AuthorizationEndpoint, TokenEndpoint: c.TokenEndpoint,
		IdentityEndpoint: c.IdentityEndpoint, RevocationEndpoint: c.RevocationEndpoint, ClientAuthentication: c.ClientAuthentication,
		Proof: proof, Mapping: c.Mapping, Domains: c.Domains,
	})
}

func providerOAuthProofToWire(proof sso.IdentityProofPolicySpec) (providerOAuthProofWire, error) {
	wire := providerOAuthProofWire{Version: proof.Version, Issuer: proof.Issuer, SubjectKind: proof.SubjectKind, EmailVerification: proof.EmailVerification}
	if proof.RoleSnapshot.Enabled() {
		selected, err := proof.RoleSnapshot.Spec()
		if err != nil {
			return providerOAuthProofWire{}, sso.ErrInvalidInput
		}
		wire.RoleSnapshot = &providerOAuthRoleSnapshotPolicyWire{
			EndpointContractID: selected.EndpointContractID, SnapshotClaim: selected.SnapshotClaim, MaximumAge: selected.MaximumAge,
		}
	}
	return wire, nil
}

func (c *providerOAuthConfiguration) UnmarshalJSON(data []byte) error {
	if c == nil {
		return sso.ErrInvalidInput
	}
	var wire providerOAuthConfigurationWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return sso.ErrInvalidInput
	}
	proof, err := wire.Proof.policy()
	if err != nil {
		return err
	}
	*c = providerOAuthConfiguration{
		AuthorizationEndpoint: wire.AuthorizationEndpoint, TokenEndpoint: wire.TokenEndpoint,
		IdentityEndpoint: wire.IdentityEndpoint, RevocationEndpoint: wire.RevocationEndpoint, ClientAuthentication: wire.ClientAuthentication,
		Proof: proof, Mapping: wire.Mapping, Domains: wire.Domains,
	}
	return nil
}

func (wire providerOAuthProofWire) policy() (sso.IdentityProofPolicySpec, error) {
	proof := sso.IdentityProofPolicySpec{Version: wire.Version, Issuer: wire.Issuer, SubjectKind: wire.SubjectKind, EmailVerification: wire.EmailVerification}
	if selected := wire.RoleSnapshot; selected != nil {
		var err error
		proof.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
			EndpointContractID: selected.EndpointContractID, SnapshotClaim: selected.SnapshotClaim, MaximumAge: selected.MaximumAge,
		})
		if err != nil {
			return sso.IdentityProofPolicySpec{}, sso.ErrInvalidInput
		}
	}
	return proof, nil
}
