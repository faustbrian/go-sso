package postgres

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

func oauth2RoleSnapshotConfigurationFixture(t *testing.T, selected bool) providerOAuthConfiguration {
	t.Helper()
	proof := sso.IdentityProofPolicySpec{Version: 4, Issuer: "https://identity.example", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim}
	if selected {
		var err error
		proof.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
			EndpointContractID: "selected-complete-role-response-v1", SnapshotClaim: "role_snapshot_at", MaximumAge: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return providerOAuthConfiguration{AuthorizationEndpoint: proof.Issuer + "/authorize", TokenEndpoint: proof.Issuer + "/token",
		IdentityEndpoint: proof.Issuer + "/identity", RevocationEndpoint: proof.Issuer + "/revoke", ClientAuthentication: sso.OAuthClientSecretPost,
		Proof: proof, Mapping: sso.AttributeMappingSpec{Version: 7, SubjectClaim: "sub", EmailClaim: "email", VerifiedEmailClaim: "email_verified", DisplayNameClaim: "name"},
		Domains: []string{"enterprise.example"}}
}

func TestOAuth2RoleSnapshotConfigurationCodecPreservesLegacyBytes(t *testing.T) {
	ordinary := oauth2RoleSnapshotConfigurationFixture(t, false)
	// This alias deliberately has no configuration codec. With absent snapshot
	// policy its encoding is the previously published storage representation.
	type legacyConfiguration providerOAuthConfiguration
	want, err := json.Marshal(legacyConfiguration(ordinary))
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(ordinary)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("snapshot-aware codec rewrote ordinary installed configuration", err)
	}
	var restored providerOAuthConfiguration
	if err := json.Unmarshal(got, &restored); err != nil || !reflect.DeepEqual(restored, ordinary) {
		t.Fatal("ordinary configuration lost its exact original values", err)
	}
}

func TestOAuth2RoleSnapshotConfigurationCodecRetainsExplicitProof(t *testing.T) {
	selected := oauth2RoleSnapshotConfigurationFixture(t, true)
	if _, err := json.Marshal(selected.Proof); err == nil {
		t.Fatal("root policy unexpectedly permits implicit serialization")
	}
	data, err := json.Marshal(selected)
	if err != nil {
		t.Fatal("native metadata owner cannot preserve its explicitly selected proof policy", err)
	}
	var restored providerOAuthConfiguration
	if err := json.Unmarshal(data, &restored); err != nil || !reflect.DeepEqual(restored, selected) {
		t.Fatal("selected proof was dropped, relabelled or changed during reconstruction", err)
	}
	policy, err := sso.NewIdentityProofPolicy(restored.Proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Spec(); err != sso.ErrInvalidInput {
		t.Fatal("restored selected metadata became usable by a legacy consumer", err)
	}
	aware, err := policy.SpecWithRoleSnapshot()
	if err != nil || aware != selected.Proof {
		t.Fatal("restored aware policy differs from original selected contract", err)
	}
	canonical, err := json.Marshal(restored)
	if err != nil || !bytes.Equal(canonical, data) {
		t.Fatal("selected metadata cannot retain the existing canonical ciphertext contract", err)
	}
}

func TestOAuth2RoleSnapshotConfigurationCodecRejectsPartialPolicy(t *testing.T) {
	selected := oauth2RoleSnapshotConfigurationFixture(t, true)
	data, err := json.Marshal(selected)
	if err != nil {
		t.Fatal("selected fixture encoding", err)
	}
	for name, replacement := range map[string][2]string{
		"contract":       {`"EndpointContractID":"selected-complete-role-response-v1"`, `"EndpointContractID":""`},
		"claim":          {`"SnapshotClaim":"role_snapshot_at"`, `"SnapshotClaim":""`},
		"missing age":    {`"MaximumAge":10000000000`, `"MaximumAge":0`},
		"fractional age": {`"MaximumAge":10000000000`, `"MaximumAge":10000000001`},
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(string(data), replacement[0], replacement[1], 1)
			if changed == string(data) {
				t.Fatal("synthetic selected-policy fixture did not contain its declared scalar")
			}
			var restored providerOAuthConfiguration
			if err := json.Unmarshal([]byte(changed), &restored); err == nil {
				t.Fatal("partial selected contract decoded as a usable ordinary or selected policy")
			}
		})
	}
}
