//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// enabledCutoverReference seals one successor credential for the exact
// installed provider, as trusted ingress would.
func enabledCutoverReference(t *testing.T, x providerEnableFixture, tenant identity.TenantID, org, provider, protocol, purpose string, secret []byte, version, generation uint64) sso.ProviderCredentialsRotateRequest {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: string(tenant), OrganizationID: org, ProviderID: provider, Protocol: protocol, Purpose: purpose,
		Generation: generation, ProviderVersion: version, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: x.config.KeyReference, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := x.config.Envelope.Encrypt(x.f.ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: x.config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	reference, err := sso.NewEncryptedCredentialReference(x.f.ctx, x.config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	return sso.ProviderCredentialsRotateRequest{CommandID: commandID(t), ProviderID: provider, ExpectedVersion: version, CredentialReference: reference,
		OverlapPolicy: sso.NewEnabledNoCredentialOverlapPolicy()}
}

type enabledProtocolCutoverState struct {
	version, enabledGeneration, generation string
	enabled                                bool
	effects, audits, events                int
}

func enabledProtocolCutoverSnapshot(t *testing.T, x providerEnableFixture, provider string) enabledProtocolCutoverState {
	t.Helper()
	var s enabledProtocolCutoverState
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT p.metadata_version::text,p.enabled,COALESCE(p.enablement_credential_generation,0)::text,c.generation::text,
 (SELECT count(*) FROM sso_providers.credential_effects WHERE provider_id=$1),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.credentials-rotate' AND outcome=1 AND subject_id=$1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_credentials_rotated.v1')
 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, provider).Scan(&s.version, &s.enabled, &s.enabledGeneration, &s.generation, &s.effects, &s.audits, &s.events); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNativeEnabledOAuth2CredentialCutoverDeniesPredecessorAndAdmitsSuccessor(t *testing.T) {
	x := newNativeOAuth2JourneyFixture(t, "linked-member")
	ctx, provider := x.start.enable.f.ctx, string(x.start.profile.ProviderID)
	before := enabledProtocolCutoverSnapshot(t, x.start.enable, provider)
	if before.version != "3" || !before.enabled || before.enabledGeneration != "1" || before.generation != "1" {
		t.Fatal("fixture is not an enabled OAuth2 provider on its first credential", before)
	}
	aware, err := nativeCredentialService(t, x.start.providers).WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	const successor = "native-oauth2-successor-client-secret-value"
	request := enabledCutoverReference(t, x.start.enable, x.start.config.TenantID, string(x.start.profile.OrganizationID), provider, "oauth2", "client-secret", []byte(successor), 3, 2)
	rotated, err := aware.ProviderCredentialsRotate(ctx, request)
	if err != nil || !rotated.Active || rotated.Version != 4 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("enabled OAuth2 cutover did not commit", err)
	}
	after := enabledProtocolCutoverSnapshot(t, x.start.enable, provider)
	if after.version != "4" || !after.enabled || after.enabledGeneration != "2" || after.generation != "2" || after.effects != before.effects+1 ||
		after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("OAuth2 cutover did not install exactly one enabled successor", after)
	}
	// The predecessor-bound callback is refused before any provider exchange.
	if denied, err := x.completion.SigninCallbackOAuth2(ctx, x.request); err == nil || denied.Completion.Outcome == identity.CommitOutcomeCommitted || x.posts.Load() != 0 {
		t.Fatal("predecessor-bound OAuth2 callback completed after cutover", err)
	}
	// A start still selecting the predecessor installation is refused.
	browser, _ := issueProviderOAuthLoginBrowser(t, x.start.providerLoginStartFixture)
	stale := x.start.request
	stale.CommandID = commandID(t)
	if stale.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("oauth2-stale-selection")); err != nil {
		t.Fatal(err)
	}
	if started, err := x.start.service.SigninStartOAuth2(ctx, stale, browser); !errors.Is(err, sso.ErrForbidden) || started.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("OAuth2 start bound the predecessor credential after cutover", err)
	}
	// The successor selection signs in and exchanges with the new secret only.
	completion := x.reselect(t, 4, 2)
	x.acceptSecret(successor)
	got, err := completion.SigninCallbackOAuth2(ctx, x.newAttempt(t))
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 1 {
		t.Fatal("new OAuth2 sign-in did not complete with the successor credential", err)
	}
	if got.Issuance.Cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("successor sign-in lost the original cookie transport")
	}
	settled := enabledProtocolCutoverSnapshot(t, x.start.enable, provider)
	if retry, err := aware.ProviderCredentialsRotate(ctx, request); err != nil || !reflect.DeepEqual(retry, rotated) {
		t.Fatal("original OAuth2 cutover retry lost its historical result", err)
	}
	staleCommand := enabledCutoverReference(t, x.start.enable, x.start.config.TenantID, string(x.start.profile.OrganizationID), provider, "oauth2", "client-secret", []byte(successor), 3, 2)
	if denied, err := aware.ProviderCredentialsRotate(ctx, staleCommand); !errors.Is(err, sso.ErrConflict) || denied.Active {
		t.Fatal("new predecessor-version OAuth2 command crossed the provider fence", err)
	}
	if !reflect.DeepEqual(settled, enabledProtocolCutoverSnapshot(t, x.start.enable, provider)) {
		t.Fatal("retry or stale command repeated the OAuth2 cutover")
	}
}

func TestNativeEnabledSAMLSignerCutoverDeniesPredecessorAndAdmitsSuccessor(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	enable := x.start.start.enable
	ctx, provider := enable.f.ctx, string(x.start.profiles[0].ProviderID)
	before := enabledProtocolCutoverSnapshot(t, enable, provider)
	if before.version != "3" || !before.enabled || before.enabledGeneration != "1" || before.generation != "1" {
		t.Fatal("fixture is not an enabled SAML provider on its first SP signer", before)
	}
	predecessor := bytes.Repeat([]byte("fixture-activation-SP-signing/"), 2)
	successor := bytes.Repeat([]byte("fixture-successor-SP-signing/"), 2)
	cutoff := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Microsecond)
	signers, err := enable.base.WithSAMLSigningCredentialValidator(func(ctx context.Context, bundle []byte, at time.Time) (time.Time, error) {
		if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || !at.Before(cutoff) || !bytes.Equal(bundle, predecessor) && !bytes.Equal(bundle, successor) {
			return time.Time{}, sso.ErrInvalidInput
		}
		return cutoff, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	aware, err := nativeCredentialService(t, signers).WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	org := string(x.start.profiles[0].OrganizationID)
	// IdP trust is never an installed credential: the aware copy refuses an
	// enabled-policy pins request before any I/O.
	pinKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinTemplate := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	pinDER, err := x509.CreateCertificate(rand.Reader, pinTemplate, pinTemplate, &pinKey.PublicKey, pinKey)
	if err != nil {
		t.Fatal(err)
	}
	pins := nativeSAMLIDPPinRequest(t, enable, 3, 4, pinDER)
	pins.OverlapPolicy = sso.NewEnabledNoCredentialOverlapPolicy()
	if denied, err := aware.ProviderCredentialsRotate(ctx, pins); !errors.Is(err, sso.ErrInvalidInput) || denied.Active {
		t.Fatal("enabled cutover accepted a SAML IdP pins request", err)
	}
	if !reflect.DeepEqual(before, enabledProtocolCutoverSnapshot(t, enable, provider)) {
		t.Fatal("refused pins cutover changed provider state")
	}
	request := enabledCutoverReference(t, enable, x.start.start.config.TenantID, org, provider, "saml", sso.SAMLSigningCredentialPurpose, successor, 3, 2)
	rotated, err := aware.ProviderCredentialsRotate(ctx, request)
	if err != nil || !rotated.Active || rotated.Version != 4 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("enabled SAML signer cutover did not commit", err)
	}
	after := enabledProtocolCutoverSnapshot(t, enable, provider)
	if after.version != "4" || !after.enabled || after.enabledGeneration != "2" || after.generation != "2" || after.effects != before.effects+1 ||
		after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("SAML cutover did not install exactly one enabled successor signer", after)
	}
	// The predecessor-bound callback is refused before response verification.
	if denied, err := x.completion.SigninCallback(ctx, x.request); err == nil || denied.Completion.Outcome == identity.CommitOutcomeCommitted || x.calls != 0 {
		t.Fatal("predecessor-bound SAML callback completed after cutover", err)
	}
	// A start still selecting the predecessor installation is refused.
	if _, started, err := x.startSAMLAttempt(t, "native-saml-stale-selection"); !errors.Is(err, sso.ErrForbidden) || started.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("SAML start bound the predecessor signer after cutover", err)
	}
	// The successor selection signs AuthnRequests with the new bundle only.
	completion := x.reselectSAMLInstallation(t, 4, 2)
	x.start.acceptBundle(successor)
	got, err := completion.SigninCallback(ctx, x.newSAMLAttempt(t, "native-saml-successor"))
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.calls != 1 {
		t.Fatal("new SAML sign-in did not complete with the successor signer", err)
	}
	settled := enabledProtocolCutoverSnapshot(t, enable, provider)
	if retry, err := aware.ProviderCredentialsRotate(ctx, request); err != nil || !reflect.DeepEqual(retry, rotated) {
		t.Fatal("original SAML cutover retry lost its historical result", err)
	}
	staleCommand := enabledCutoverReference(t, enable, x.start.start.config.TenantID, org, provider, "saml", sso.SAMLSigningCredentialPurpose, successor, 3, 2)
	if denied, err := aware.ProviderCredentialsRotate(ctx, staleCommand); !errors.Is(err, sso.ErrConflict) || denied.Active {
		t.Fatal("new predecessor-version SAML command crossed the provider fence", err)
	}
	if !reflect.DeepEqual(settled, enabledProtocolCutoverSnapshot(t, enable, provider)) {
		t.Fatal("retry or stale command repeated the SAML cutover")
	}
}
