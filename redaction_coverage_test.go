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
// renders only a redacted name under every verb, and implements the exact
// redaction methods listed for it: a value that loses one fails here.
func TestSensitiveValuesAreRedacted(t *testing.T) {
	type expectation struct {
		value                      any
		logValue, json, marshaling bool
	}
	full := func(v any) expectation { return expectation{value: v, logValue: true, json: true, marshaling: true} }
	noLog := func(v any) expectation { return expectation{value: v, json: true, marshaling: true} }
	for _, e := range []expectation{
		full(zeroOf[IdentityProofPolicy]()), noLog(zeroOf[TypedProviderConfiguration]()), noLog(zeroOf[CredentialCheckpoint]()), noLog(zeroOf[OIDCUserInfoPolicy]()),
		noLog(zeroOf[ProviderDisableRequest]()), full(zeroOf[BreakGlassIssueRequest]()), full(zeroOf[SigninStartRequest]()), noLog(zeroOf[ChallengeRecord]()),
		noLog(zeroOf[DomainRoute]()), full(zeroOf[ProtocolAssertion]()), full(zeroOf[BreakGlassIssueResult]()), full(zeroOf[SigninStartResult]()),
		full(zeroOf[EnforcementUpdateRequest]()), full(zeroOf[OAuthRoleSnapshotEvidence]()), full(zeroOf[LoginTransaction]()), full(zeroOf[OAuthRoleSnapshotEvidenceSpec]()),
		full(zeroOf[ProtocolStartResult]()), full(zeroOf[EnforcementUpdateResult]()), noLog(zeroOf[ProviderEnableRequest]()), full(zeroOf[ProtocolCallback]()),
		full(zeroOf[SAMLConfiguration]()), {value: zeroOf[DiscoverRequest]()}, noLog(zeroOf[EncryptedCredentialReference]()), noLog(zeroOf[DomainProofRequest]()),
		noLog(zeroOf[DomainProofCheckpoint]()), full(zeroOf[AttributeProvenance]()), noLog(zeroOf[DomainProofObservation]()), full(zeroOf[VerifiedAttributeSpec]()),
		full(zeroOf[ProviderRegisterOauthRequest]()), noLog(zeroOf[CredentialOverlapPolicy]()), full(zeroOf[VerifiedAttribute]()), full(zeroOf[ProviderRegisterSamlRequest]()),
		noLog(zeroOf[IssuedDomainProofSpec]()), noLog(zeroOf[ProviderCredentialsRotateRequest]()), noLog(zeroOf[DomainConfig]()), full(zeroOf[DirectoryDelta]()),
		noLog(&DomainObserver{}), full(zeroOf[DirectoryDeltaBatch]()), full(zeroOf[DirectoryApplyResult]()), full(zeroOf[LoginIntent]()),
		full(zeroOf[RefreshEnterpriseToken]()), full(zeroOf[RevokeEnterpriseToken]()), noLog(zeroOf[DomainRouteRequest]()), noLog(&Service{}),
		noLog(zeroOf[DomainChallengeResult]()), full(zeroOf[DirectoryUserAdmission]()), full(zeroOf[OAuthRoleSnapshotPolicy]()), noLog(zeroOf[RecoveryExclusion]()),
		full(zeroOf[OAuthRoleSnapshotPolicySpec]()), noLog(zeroOf[EnforcementPolicy]()), full(zeroOf[DirectoryUserDeprovision]()), full(zeroOf[SAMLIDPMetadataReference]()),
		noLog(zeroOf[ActiveTransactionDisposition]()), noLog(zeroOf[AttributeMapping]()), noLog(zeroOf[OIDCStaticMetadata]()), full(zeroOf[TokenVersionSpec]()),
		full(zeroOf[TokenVersion]()),
	} {
		value := e.value
		t.Run(strings.TrimPrefix(fmt.Sprintf("%T", value), "*"), func(t *testing.T) {
			if _, ok := value.(fmt.Formatter); !ok {
				t.Fatal("the value has no redacting Format method")
			}
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(verb, value); !strings.Contains(got, "(redacted)") {
					t.Fatal("format", verb, "rendered", got)
				}
			}
			logger, ok := value.(slog.LogValuer)
			if ok != e.logValue {
				t.Fatal("the LogValue method was", map[bool]string{true: "added", false: "lost"}[ok])
			}
			if ok && !strings.Contains(logger.LogValue().String(), "(redacted)") {
				t.Fatal("log value rendered", logger.LogValue().String())
			}
			if _, ok := value.(json.Marshaler); ok != e.json {
				t.Fatal("the MarshalJSON method was", map[bool]string{true: "added", false: "lost"}[ok])
			}
			if e.json {
				if data, err := json.Marshal(value); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
					t.Fatal("a JSON encoding was produced", string(data), err)
				}
			}
			marshaler, ok := value.(encoding.TextMarshaler)
			if ok != e.marshaling {
				t.Fatal("the MarshalText method was", map[bool]string{true: "added", false: "lost"}[ok])
			}
			if ok {
				if data, err := marshaler.MarshalText(); !errors.Is(err, ErrSensitiveSerialization) || data != nil {
					t.Fatal("a text encoding was produced", string(data), err)
				}
			}
		})
	}
}
