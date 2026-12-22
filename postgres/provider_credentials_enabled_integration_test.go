//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type enabledCutoverState struct {
	version, enabledGeneration, generation, credentialVersion string
	enabled                                                   bool
	credential                                                []byte
	audits, events, effects                                   int
}

func enabledCutoverSnapshot(t *testing.T, x nativeCallbackJourneyFixture) enabledCutoverState {
	t.Helper()
	profile := x.start.config.Profiles[0]
	var state enabledCutoverState
	err := x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT p.metadata_version::text,p.enabled,COALESCE(p.enablement_credential_generation,0)::text,c.generation::text,c.provider_version::text,c.envelope,
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.credentials-rotate' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='sso.provider_credentials_rotated.v1'),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE provider_id=$3)
 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
		string(x.start.config.TenantID), string(profile.OrganizationID), string(profile.ProviderID)).Scan(&state.version, &state.enabled, &state.enabledGeneration, &state.generation, &state.credentialVersion, &state.credential, &state.audits, &state.events, &state.effects)
	if err != nil {
		t.Fatal("inspect enabled provider installation", err)
	}
	return state
}

func enabledCutoverProof(t *testing.T, x nativeCallbackJourneyFixture, version uint64) []byte {
	t.Helper()
	profile := x.start.config.Profiles[0]
	var wire []byte
	if err := x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT enablement_proof FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.start.config.TenantID), string(profile.OrganizationID), string(profile.ProviderID)).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(x.start.config.TenantID), "organization": string(profile.OrganizationID), "provider": string(profile.ProviderID), "protocol": "oidc", "purpose": "enablement-proof", "version": strconv.FormatUint(version, 10)})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := x.start.config.Envelope.Decrypt(x.start.enable.f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal("enablement proof is not readable at the installed version", err)
	}
	return plain
}

func enabledCutoverRequest(t *testing.T, x nativeCallbackJourneyFixture, secret []byte, version, generation uint64, policy sso.CredentialOverlapPolicy) sso.ProviderCredentialsRotateRequest {
	t.Helper()
	ctx, profile := x.start.enable.f.ctx, x.start.config.Profiles[0]
	at := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: string(x.start.config.TenantID), OrganizationID: string(profile.OrganizationID),
		ProviderID: string(profile.ProviderID), Protocol: "oidc", Purpose: "client-secret", Generation: generation, ProviderVersion: version,
		Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: x.start.enable.config.KeyReference, IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := x.start.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: x.start.config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	reference, err := sso.NewEncryptedCredentialReference(ctx, x.start.config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	return sso.ProviderCredentialsRotateRequest{CommandID: commandID(t), ProviderID: string(profile.ProviderID), ExpectedVersion: version, CredentialReference: reference, OverlapPolicy: policy}
}

func TestNativeEnabledCredentialCutoverDeniesPredecessorAndAdmitsSuccessor(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	ctx := x.start.enable.f.ctx
	successor := []byte("native-enterprise-successor-client-secret")
	before := enabledCutoverSnapshot(t, x)
	if before.version != "3" || !before.enabled || before.enabledGeneration != "1" || before.generation != "1" {
		t.Fatal("fixture is not an enabled provider on its first credential", before)
	}
	originalProof := enabledCutoverProof(t, x, 3)
	unaware := nativeCredentialService(t, x.start.enable.base)
	aware, err := unaware.WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	enabledPolicy := sso.NewEnabledNoCredentialOverlapPolicy()
	if out, err := unaware.ProviderCredentialsRotate(ctx, enabledCutoverRequest(t, x, successor, 3, 2, enabledPolicy)); !errors.Is(err, sso.ErrInvalidInput) || out.Active {
		t.Fatal("disabled-only credential service accepted enabled cutover", err)
	}
	if out, err := aware.ProviderCredentialsRotate(ctx, enabledCutoverRequest(t, x, successor, 3, 2, sso.NewNoCredentialOverlapPolicy())); err == nil || out.Active {
		t.Fatal("disabled-profile rotation replaced an enabled provider credential", err)
	}
	if out, err := aware.ProviderCredentialsRotate(ctx, enabledCutoverRequest(t, x, successor, 3, 3, enabledPolicy)); !errors.Is(err, sso.ErrConflict) || out.Active {
		t.Fatal("cutover skipped the strictly next credential generation", err)
	}
	if !reflect.DeepEqual(before, enabledCutoverSnapshot(t, x)) {
		t.Fatal("refused cutover changed the enabled installation")
	}

	request := enabledCutoverRequest(t, x, successor, 3, 2, enabledPolicy)
	rotated, err := aware.ProviderCredentialsRotate(ctx, request)
	if err != nil || !rotated.Active || rotated.Version != 4 || rotated.ReconciliationRequired || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("enabled immediate cutover did not commit", err)
	}
	after := enabledCutoverSnapshot(t, x)
	if after.version != "4" || !after.enabled || after.enabledGeneration != "2" || after.generation != "2" || after.credentialVersion != "4" ||
		bytes.Equal(after.credential, before.credential) || after.audits != before.audits+1 || after.events != before.events+1 || after.effects != before.effects+1 {
		t.Fatal("cutover did not atomically install exactly one enabled successor", after)
	}
	if !bytes.Equal(originalProof, enabledCutoverProof(t, x, 4)) {
		t.Fatal("cutover renewed or replaced the original domain proof")
	}

	// The browser that started on the predecessor installation is refused
	// before any provider exchange; it never borrows either credential.
	if denied, err := x.completion.SigninCallback(ctx, x.request); err == nil || denied.Completion.Outcome == identity.CommitOutcomeCommitted || x.posts.Load() != 0 {
		t.Fatal("predecessor-bound callback completed after immediate cutover", err)
	}
	// A start still selecting the predecessor installation is refused.
	if _, stale, err := startNativeCallbackJourneyAttempt(t, x.start, "native-enterprise-stale-selection"); !errors.Is(err, sso.ErrForbidden) || stale.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("start bound the predecessor credential after immediate cutover", err)
	}
	// The trusted selection of the successor installation admits new sign-ins,
	// which exchange with the successor secret only.
	completion := x.reselect(t, 4, 2)
	x.acceptSecret(successor)
	next := x.newAttempt(t, "native-enterprise-successor-code", nil, time.Time{})
	got, err := completion.SigninCallback(ctx, next)
	if err != nil || got.Completion.Outcome != identity.CommitOutcomeCommitted || got.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 1 {
		logNativeCallbackJourneyFailure(t, x)
		t.Fatal("new sign-in did not complete with the successor credential", err)
	}
	settled := enabledCutoverSnapshot(t, x)

	if retry, err := aware.ProviderCredentialsRotate(ctx, request); err != nil || !reflect.DeepEqual(retry, rotated) {
		t.Fatal("original cutover retry did not return its exact historical result", err)
	}
	if denied, err := aware.ProviderCredentialsRotate(ctx, enabledCutoverRequest(t, x, successor, 3, 2, enabledPolicy)); !errors.Is(err, sso.ErrConflict) || denied.Active {
		t.Fatal("new predecessor-version command crossed the current-provider fence", err)
	}
	if !reflect.DeepEqual(settled, enabledCutoverSnapshot(t, x)) {
		t.Fatal("retry or stale command repeated the cutover")
	}
}

func TestNativeEnabledCredentialCutoverConcurrentCommandsCommitOneSuccessor(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	ctx := x.start.enable.f.ctx
	before := enabledCutoverSnapshot(t, x)
	aware, err := nativeCredentialService(t, x.start.enable.base).WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	policy := sso.NewEnabledNoCredentialOverlapPolicy()
	requests := []sso.ProviderCredentialsRotateRequest{
		enabledCutoverRequest(t, x, []byte("native-enterprise-racing-secret-one"), 3, 2, policy),
		enabledCutoverRequest(t, x, []byte("native-enterprise-racing-secret-two"), 3, 2, policy),
	}
	type outcome struct {
		result sso.ProviderCredentialsRotateResult
		err    error
	}
	outcomes := make([]outcome, len(requests))
	var wg sync.WaitGroup
	release := make(chan struct{})
	for i, request := range requests {
		wg.Go(func() {
			<-release
			result, err := aware.ProviderCredentialsRotate(ctx, request)
			outcomes[i] = outcome{result, err}
		})
	}
	close(release)
	wg.Wait()
	committed, conflicts := 0, 0
	for _, o := range outcomes {
		switch {
		case o.err == nil && o.result.Active && o.result.Version == 4 && o.result.Completion.Outcome == identity.CommitOutcomeCommitted:
			committed++
		case errors.Is(o.err, sso.ErrConflict) && !o.result.Active && !o.result.ReconciliationRequired:
			conflicts++
		default:
			t.Fatal("concurrent cutover returned neither one commit nor a known conflict", o.err, o.result.Completion.Outcome)
		}
	}
	if committed != 1 || conflicts != 1 {
		t.Fatal("concurrent cutovers did not commit exactly one successor", committed, conflicts)
	}
	after := enabledCutoverSnapshot(t, x)
	if after.version != "4" || after.enabledGeneration != "2" || after.generation != "2" || after.audits != before.audits+1 || after.events != before.events+1 || after.effects != before.effects+1 {
		t.Fatal("concurrent cutovers installed more or less than one successor", after)
	}
}

func TestNativeEnabledCredentialCutoverThroughOriginalBrowser(t *testing.T) {
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	f := x.f
	enabled, err := x.service.ProviderEnable(f.ctx, x.request)
	if err != nil || !enabled.Provider.Enabled || enabled.Provider.Version != 3 {
		t.Fatal("enable the OIDC provider before browser cutover", err)
	}
	key, err := session.NewCSRFKey(1, []byte("provider-credential-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(f.ctx, f, key, token); err != nil {
		t.Fatal(err)
	}
	browser := ssopg.ProviderCredentialsBrowserConfig{TenantID: "org-test-basic", OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
		Cookie: f.auth("org-test-basic", "owner").Bearer, CSRF: token, CSRFKeys: []session.CSRFKey{key},
		Authority: providerCredentialsBrowserPolicyFunc(providerCredentialsBrowserOwner), IngressKeyID: x.config.KeyReference, MaximumReferenceLifetime: time.Minute}
	original := providerCredentialsBrowserService(t, f, x.config, browser)
	aware, err := original.WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	native := nativeCredentialRequestForTenant(t, f, "org-test-basic", x.config, x.request.ProviderID, 3, 2)
	originalKey, err := identity.NewIdempotencyKey([]byte("browser-enabled-cutover"))
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.ProviderCredentialsBrowserRequest{ProviderID: native.ProviderID, ExpectedVersion: 3, CredentialReference: native.CredentialReference,
		OverlapPolicy: sso.NewEnabledNoCredentialOverlapPolicy(), Key: originalKey}
	before := providerCredentialsBrowserCounts(t, f)
	if denied, err := original.ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrInvalidInput) || denied.Active {
		t.Fatal("ordinary browser service accepted enabled cutover", err)
	}
	if providerCredentialsBrowserCounts(t, f) != before {
		t.Fatal("refused browser cutover admitted a key or command")
	}
	// The aware copy still requires the original browser's CSRF custody.
	foreignToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	mismatched := browser
	mismatched.CSRF = foreignToken
	deniedAware, err := providerCredentialsBrowserService(t, f, x.config, mismatched).WithEnabledCredentialCutover()
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := deniedAware.ProviderCredentialsRotate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Active {
		t.Fatal("aware browser cutover bypassed original CSRF custody", err)
	}
	if providerCredentialsBrowserCounts(t, f) != before {
		t.Fatal("denied browser custody admitted a cutover key or command")
	}
	rotated, err := aware.ProviderCredentialsRotate(f.ctx, request)
	if err != nil || !rotated.Active || rotated.Version != 4 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("browser enabled cutover did not commit", err)
	}
	var version, enabledGeneration, generation string
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.metadata_version::text,p.enabled,p.enablement_credential_generation::text,c.generation::text FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, x.request.ProviderID).Scan(&version, &active, &enabledGeneration, &generation); err != nil ||
		version != "4" || !active || enabledGeneration != "2" || generation != "2" {
		t.Fatal("browser cutover did not install the enabled successor", version, active, enabledGeneration, generation, err)
	}
	after := providerCredentialsBrowserCounts(t, f)
	if after.commands != before.commands+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("browser cutover wrote the wrong effects", before, after)
	}
	if retry, err := aware.ProviderCredentialsRotate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, rotated) {
		t.Fatal("original browser key did not recover the cutover result", err)
	}
	stale := request
	stale.Key, err = identity.NewIdempotencyKey([]byte("browser-enabled-cutover-stale"))
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := aware.ProviderCredentialsRotate(f.ctx, stale); !errors.Is(err, sso.ErrConflict) || denied.Active {
		t.Fatal("new browser key crossed the current-provider fence", err)
	}
	if providerCredentialsBrowserCounts(t, f) != after {
		t.Fatal("retry or stale browser key repeated the cutover")
	}
}
