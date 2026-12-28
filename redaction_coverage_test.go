package sso

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func zeroOf[T any]() any {
	var value T
	return value
}

// Every value that can carry configuration, credentials, subjects or proof
// renders only a redacted name and refuses its JSON and text encodings.
func TestSensitiveValuesAreRedacted(t *testing.T) {
	for _, value := range []any{
		zeroOf[IdentityProofPolicy](), zeroOf[TypedProviderConfiguration](), zeroOf[CredentialCheckpoint](), zeroOf[OIDCUserInfoPolicy](),
		zeroOf[ProviderDisableRequest](), zeroOf[BreakGlassIssueRequest](), zeroOf[SigninStartRequest](), zeroOf[ChallengeRecord](),
		zeroOf[DomainRoute](), zeroOf[ProtocolAssertion](), zeroOf[BreakGlassIssueResult](), zeroOf[SigninStartResult](),
		zeroOf[EnforcementUpdateRequest](), zeroOf[OAuthRoleSnapshotEvidence](), zeroOf[LoginTransaction](), zeroOf[OAuthRoleSnapshotEvidenceSpec](),
		zeroOf[ProtocolStartResult](), zeroOf[EnforcementUpdateResult](), zeroOf[ProviderEnableRequest](), zeroOf[ProtocolCallback](),
		zeroOf[SAMLConfiguration](), zeroOf[DiscoverRequest](), zeroOf[EncryptedCredentialReference](), zeroOf[DomainProofRequest](),
		zeroOf[DomainProofCheckpoint](), zeroOf[AttributeProvenance](), zeroOf[DomainProofObservation](), zeroOf[VerifiedAttributeSpec](),
		zeroOf[ProviderRegisterOauthRequest](), zeroOf[CredentialOverlapPolicy](), zeroOf[VerifiedAttribute](), zeroOf[ProviderRegisterSamlRequest](),
		zeroOf[IssuedDomainProofSpec](), zeroOf[ProviderCredentialsRotateRequest](), zeroOf[DomainConfig](), zeroOf[DirectoryDelta](),
		&DomainObserver{}, zeroOf[DirectoryDeltaBatch](), zeroOf[DirectoryApplyResult](), zeroOf[LoginIntent](),
		zeroOf[RefreshEnterpriseToken](), zeroOf[RevokeEnterpriseToken](), zeroOf[DomainRouteRequest](), &Service{},
		zeroOf[DomainChallengeResult](), zeroOf[DirectoryUserAdmission](), zeroOf[OAuthRoleSnapshotPolicy](), zeroOf[RecoveryExclusion](),
		zeroOf[OAuthRoleSnapshotPolicySpec](), zeroOf[EnforcementPolicy](), zeroOf[DirectoryUserDeprovision](), zeroOf[SAMLIDPMetadataReference](),
		zeroOf[ActiveTransactionDisposition](), zeroOf[AttributeMapping](), zeroOf[OIDCStaticMetadata](), zeroOf[TokenVersionSpec](),
		zeroOf[TokenVersion](),
	} {
		name := strings.TrimPrefix(fmt.Sprintf("%T", value), "*")
		t.Run(name, func(t *testing.T) {
			if _, ok := value.(fmt.Formatter); ok {
				for _, verb := range []string{"%v", "%+v", "%#v"} {
					if got := fmt.Sprintf(verb, value); !strings.Contains(got, "(redacted)") {
						t.Fatal("format", verb, "rendered", got)
					}
				}
			}
			if logger, ok := value.(slog.LogValuer); ok && !strings.Contains(logger.LogValue().String(), "(redacted)") {
				t.Fatal("log value rendered", logger.LogValue().String())
			}
			if _, ok := value.(json.Marshaler); ok {
				if data, err := json.Marshal(value); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
					t.Fatal("a JSON encoding was produced", string(data), err)
				}
			}
			if marshaler, ok := value.(encoding.TextMarshaler); ok {
				if data, err := marshaler.MarshalText(); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
					t.Fatal("a text encoding was produced", string(data), err)
				}
			}
		})
	}
}
