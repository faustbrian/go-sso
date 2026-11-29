//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type nativeSAMLProviderSibling struct {
	Profile  ssopg.StaticSAMLLoginProfile
	Session  session.SessionSpec
	Issuance identity.CommandID
}

// Call once after the original fixture has committed its SAML callback and
// before deleting either provider. Nil signingBundle selects the existing
// default fixture bundle; a custom original fixture must pass its exact bundle.
// No session, issuance, command outcome or provider state is seeded directly.
func newNativeSAMLProviderSibling(t *testing.T, original *nativeSAMLCallbackFixture, signingBundle []byte) nativeSAMLProviderSibling {
	t.Helper()
	f, cfg := original.start.start.enable.f, original.start.start.config
	ctx := f.ctx
	var user identity.UserID
	var originalSession string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id,session_id FROM organization_sessions.session_issuances
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.sso.saml-acs'`, cfg.TenantID, original.binary).Scan(&user, &originalSession); err != nil {
		t.Fatal("the sibling fixture requires an already committed native SAML session on this primary", err)
	}
	activation := original.start.start.enable
	registration := providerSAMLRegistrationRequest(t, string(activation.proof.OrganizationID))
	metadata, err := registration.Configuration.Spec()
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "urn:example:enterprise-idp-deletion-sibling"
	metadata.EntityID = issuer
	registration.Configuration, err = sso.NewSAMLConfiguration(metadata)
	if err != nil {
		t.Fatal(err)
	}
	registration.Domains = []string{activation.proof.Domain}
	registration.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-saml-deletion-sibling-register"))
	if err != nil {
		t.Fatal(err)
	}
	registered, err := activation.base.ProviderRegisterSaml(ctx, registration)
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.Enabled ||
		registered.Provider.ID == "" || registered.Provider.ID == string(original.request.ProviderID) {
		t.Fatal("register a distinct real SAML provider under the original organization", err)
	}
	bundle := bytes.Clone(signingBundle)
	if bundle == nil {
		bundle = bytes.Repeat([]byte("fixture-activation-SP-signing/"), 2)
	}
	defer clear(bundle)
	credential := nativeSAMLSigningCredentialRequestForTenant(t, f, activation.config, cfg.TenantID, registered.Provider.ID, 1, 1, bundle)
	installed, err := nativeCredentialService(t, activation.base).ProviderCredentialsRotate(ctx, credential)
	if err != nil || installed.Completion.Outcome != identity.CommitOutcomeCommitted || installed.Version != 2 || !installed.Active {
		t.Fatal("install the sibling provider's own native encrypted SP signer", err)
	}
	checkpoint, err := activation.service.ObserveSAMLProviderCredentialCheckpoint(ctx, registered.Provider.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	enableKey, err := identity.NewIdempotencyKey([]byte("native-saml-deletion-sibling-enable"))
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := activation.service.ProviderEnable(ctx, sso.ProviderEnableRequest{
		ProviderID: registered.Provider.ID, ExpectedVersion: 2, CredentialCheckpoint: checkpoint, IdempotencyKey: enableKey,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(activation.proof), ProofVersion: activation.proof.ProofVersion},
	})
	if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled {
		t.Fatal("enable the sibling provider through the original organization-owned domain proof", err)
	}
	profile := original.start.profiles[0]
	profile.ProviderID, profile.ProviderVersion, profile.MappingVersion = sso.ProviderID(enabled.Provider.ID), enabled.Provider.Version, enabled.Provider.MappingVersion
	profile.CredentialGeneration = 1
	namespace, err := ssopg.SSOSAMLAccountProviderNamespace(profile.OrganizationID, profile.ProviderID)
	if err != nil {
		t.Fatal(err)
	}
	const credentialID, accountID = "saml-sibling-provider-credential", "saml-sibling-linked-account"
	// Like the original callback fixture, these are preexisting linked-account
	// inputs. Only the native callback below may create the sibling session.
	nativeCallbackJourneyExec(t, original.start.start, `INSERT INTO identity.credential_references
 (tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,3,'sso',1,true)`, cfg.TenantID, user, credentialID)
	nativeCallbackJourneyExec(t, original.start.start, `WITH a AS (SELECT $3::text AS provider,$4::text AS issuer,$5::text AS subject)
 INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT $1,$2,$6,provider,issuer,subject,
 sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a`,
		cfg.TenantID, user, namespace, issuer, nativeSAMLCallbackSubject, accountID)
	nativeCallbackJourneyExec(t, original.start.start, `INSERT INTO identity.account_credentials
 (tenant_id,user_id,credential_id,account_id) VALUES($1,$2,$3,$4)`, cfg.TenantID, user, credentialID, accountID)
	acs := cfg.Origin + "/saml2/" + string(profile.ProviderID) + "/acs"
	policy := nativeSAMLCallbackPolicy{tenant: cfg.TenantID}
	executor, err := sessionpg.NewPreAuthIssueExecutor(f.pool, sessionpg.PreAuthIssueExecutorConfig{
		Repository: cfg.Session, Coordinator: cfg.Coordinator, Authorization: policy, Clock: clock.System{},
		ActorID: cfg.ActorID, Action: "identity.sso.saml-acs", Origin: cfg.Origin, CallbackURL: acs,
		PolicyID: cfg.PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	flowIssuer, err := session.NewSAMLFrontchannelIssuer(executor, session.PreAuthIssuerConfig{
		ActorID: cfg.ActorID, Action: "identity.sso.saml-acs", Origin: cfg.Origin, CallbackURL: acs,
		PolicyID: cfg.PolicyID, PolicyVersion: 1, Clock: clock.System{}, MaximumDuration: 4 * time.Second,
		FlowTTL: 5 * time.Minute, LookupKey: cfg.FlowKeys[0], TokenSize: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := flowIssuer.Prepare(session.PreAuthPrepareInput{CommandID: commandID(t), TenantID: cfg.TenantID,
		CorrelationID: "native-saml-deletion-sibling-browser", Remember: original.start.start.originalFlow.Intent.Remember})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := flowIssuer.Issue(ctx, prepared)
	if err != nil || flow.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue genuine exact-ACS browser custody for the sibling provider", err)
	}
	boundFlow, err := flow.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	flowCookie, err := flow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	browser := original.start.start.browser
	browser.FlowID, browser.FlowCookie = boundFlow.Binding.ID, authentication.NewBearerCredential(flowCookie)
	var signed ssopg.SAMLAuthnRedirectInput
	sign := func(ctx context.Context, input ssopg.SAMLAuthnRedirectInput, bundle []byte, at time.Time) (url.URL, time.Time, error) {
		signed = input
		return original.start.sign(ctx, input, bundle, at)
	}
	login, err := ssopg.NewProviderLoginServiceWithSAML(original.start.router, cfg, []ssopg.StaticSAMLLoginProfile{profile}, sign)
	if err != nil {
		t.Fatal(err)
	}
	request := original.start.request
	request.ProviderID = profile.ProviderID
	request.IdempotencyKey = identity.IdempotencyKey{}
	started, err := login.SigninStartSAML(ctx, request, browser)
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || signed.RequestID == "" || signed.AssertionConsumerURL != acs {
		t.Fatal("commit genuine native SAML start for the sibling provider", err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	const response = "native-sibling-trusted-protocol-response-not-XML"
	verifications := 0
	completion, err := ssopg.NewProviderSAMLLoginCompletionService(login, ssopg.ProviderSAMLLoginCompletionConfig{
		Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: original.csrf,
		Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: original.lookup, TokenSize: 32, Cookie: cookie},
		Verify: func(ctx context.Context, input ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedResponse, error) {
			verifications++
			if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || input.IdentityProviderEntityID != issuer ||
				input.RequestID != signed.RequestID || input.AssertionConsumerURL != acs || input.SPEntityID != signed.SPEntityID ||
				input.SAMLResponse != response || !input.Now.Before(input.ExpiresAt) || len(input.SigningCertificates) != 1 ||
				!bytes.Equal(input.SigningCertificates[0], metadata.SigningCertificates[0]) {
				t.Error("sibling verifier did not receive the exact installed provider and native request")
				return ssopg.SAMLVerifiedResponse{}, sso.ErrInvalidInput
			}
			until := input.Now.Add(time.Minute)
			return ssopg.SAMLVerifiedResponse{ResponseID: "_native-sibling-response", AssertionID: "_native-sibling-assertion",
				ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
				SessionIndex: "native-sibling-session-index", AssertionExpiresAt: until, ValidUntil: until}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := completion.SigninCallback(ctx, ssopg.SAMLSigninCallbackRequest{ProviderID: profile.ProviderID, ReceivedAssertionConsumerURL: acs,
		RelayState: started.RedirectURI.Query().Get("RelayState"), SAMLResponse: response, Browser: browser})
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || verifications != 1 {
		t.Fatal("issue the same member's real session through a distinct SAML provider on the original primary", err)
	}
	member, err := issued.Issuance.Session.Bindings()
	if err != nil || member.TenantID != cfg.TenantID || member.UserID != user || member.SessionID == originalSession ||
		member.Authentication.Proof.Method != "sso-saml" || member.Authentication.CredentialID != credentialID || profile.OrganizationID != original.start.profiles[0].OrganizationID {
		t.Fatal("sibling issuance lost distinct provider/session scope or the original member and organization", err)
	}
	return nativeSAMLProviderSibling{Profile: profile, Session: member, Issuance: issued.Completion.Binding.CommandID}
}
