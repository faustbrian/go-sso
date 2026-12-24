package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

const providerSigninStart = "identity.sso.signin-start"
const providerOIDCCallback = "identity.sso.oidc-callback"

// The encrypted request map holds several independently bounded URLs. JSON
// escaping can expand their wire representation even though each is valid.
const providerLoginRequestPlainLimit = 128 << 10
const providerLoginRequestWireLimit = 192 << 10

type providerLoginStoredCommand identity.CommandBinding
type providerLoginStoredRequestKey kernel.RequestKeyPreparationBinding

// Only the original durable request mapping can reconstruct this projection.
// The projected route carries the original observations, not renewed authority.
type providerLoginStartInput struct {
	Command                                       providerLoginStoredCommand
	Intent                                        [32]byte
	ProviderID                                    sso.ProviderID
	ProviderVersion, Generation, RoutePolicy      uint64
	Proof                                         organization.DomainProofKey
	RouteObservedAt, RouteValidUntil              time.Time
	Organization                                  organization.CredentialAuthorityObservation
	GlobalVersion, TenantVersion, MappingVersion  uint64
	Issuer, AuthorizationEndpoint, ClientID       string
	ProtocolRedirectURI                           string
	BrowserOrigin, SuccessCallback, ErrorCallback string
	Remember                                      session.RememberPolicySpec
	Started, Issued, Expires                      time.Time
	Link                                          *providerLoginMemberIntent                   `json:",omitempty"`
	MemberAuthority                               *organization.CredentialAuthorityObservation `json:",omitempty"`
	MemberReadUntil                               time.Time                                    `json:",omitzero"`
	Protocol                                      string                                       `json:",omitempty"`
	AuthorizationPrompt                           string                                       `json:",omitempty"`
	AuthorizationLoginHint                        string                                       `json:",omitempty"`
	UserInfo                                      *sso.OIDCUserInfoPolicySpec                  `json:",omitempty"`
	SAMLOmitRelayState                            bool                                         `json:",omitempty"`
	SAMLRequiredAuthenticationContext             string                                       `json:",omitempty"`
}

func (i providerLoginStartInput) authorizationOptions() oauth.OIDCAuthorizationOptions {
	return oauth.OIDCAuthorizationOptions{Prompt: i.AuthorizationPrompt, LoginHint: i.AuthorizationLoginHint}
}

func optionalOIDCUserInfoSpec(policy sso.OIDCUserInfoPolicy) *sso.OIDCUserInfoPolicySpec {
	if !policy.Enabled() {
		return nil
	}
	spec, _ := policy.Spec()
	return &spec
}

func (i providerLoginStartInput) userInfoPolicy() (sso.OIDCUserInfoPolicy, error) {
	if i.UserInfo == nil {
		return sso.OIDCUserInfoPolicy{}, nil
	}
	return sso.NewOIDCUserInfoPolicy(*i.UserInfo)
}

func (i providerLoginStartInput) matchesUserInfoPolicy(policy sso.OIDCUserInfoPolicy) bool {
	original, err := i.userInfoPolicy()
	return err == nil && original.Equal(policy)
}

func (i providerLoginStartInput) authority() (providerLoginAuthority, error) {
	proof := sso.DomainProofCheckpoint{Key: i.Proof, ProofVersion: i.Proof.ProofVersion}
	binding := sso.DomainRouteBinding{
		ProviderID: i.ProviderID, ProviderVersion: i.ProviderVersion, CredentialGeneration: i.Generation,
		PolicyVersion: i.RoutePolicy, Proof: proof, ObservedAt: i.RouteObservedAt, ValidUntil: i.RouteValidUntil,
	}
	create := sso.NewDomainRoute
	switch i.Protocol {
	case providerProtocolOAuth2:
		create = sso.NewOAuth2DomainRoute
	case providerProtocolSAML:
		create = sso.NewSAMLDomainRoute
	case "":
	default:
		return providerLoginAuthority{}, identity.ForbiddenError{}
	}
	route, err := create(binding)
	if err != nil {
		return providerLoginAuthority{}, identity.ForbiddenError{}
	}
	return providerLoginAuthority{route: route, organization: i.Organization}, nil
}

func (i providerLoginStartInput) payload() providerLoginPayloadInput {
	return providerLoginPayloadInput{
		Command: identity.CommandBinding(i.Command), OrganizationID: string(i.Proof.OrganizationID),
		ProviderID: string(i.ProviderID), ProviderVersion: i.ProviderVersion, CredentialGeneration: i.Generation, MappingVersion: i.MappingVersion,
		Issuer: i.Issuer, ClientID: i.ClientID, RedirectURI: i.ProtocolRedirectURI,
		BrowserOrigin: i.BrowserOrigin, SuccessCallback: i.SuccessCallback, ErrorCallback: i.ErrorCallback, Remember: i.Remember,
		InputFingerprint: i.Intent, IssuedAt: i.Issued, ExpiresAt: i.Expires, Link: i.Link, Protocol: i.Protocol, SAMLOmitRelayState: i.SAMLOmitRelayState,
		SAMLRequiredAuthenticationContext: i.SAMLRequiredAuthenticationContext,
	}
}

type providerLoginPhase struct {
	service  *ProviderLoginService
	request  sso.SigninStartRequest
	browser  ProviderLoginBrowser
	member   *providerLoginMemberAdmission
	protocol string // empty preserves the existing OIDC profile and persisted bytes
	flow     session.PreAuthTransaction
	intent   [32]byte
	input    *providerLoginStartInput
	registry *kernel.ContributorRegistry
	restored providerLoginRestoration
	denied   bool
}

func (p *providerLoginPhase) readBrowser(ctx context.Context) error {
	pool := p.service.router.pool.Raw()
	var started, now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&started); err != nil {
		return identity.UnavailableError{}
	}
	flow, err := sessionpg.ReadPreAuth(ctx, pool, p.service.config.Session, p.service.config.TenantID, p.browser.FlowID)
	if err != nil {
		return err
	}
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return identity.UnavailableError{}
	}
	if now.Before(started) || !now.Before(started.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	if err := p.requireBrowser(flow, now.UTC()); err != nil {
		return err
	}
	p.flow = flow
	return nil
}

func (p *providerLoginPhase) requireBrowser(flow session.PreAuthTransaction, now time.Time) error {
	remember, err := p.request.LoginIntent.RememberPolicy()
	if err != nil {
		return identity.ForbiddenError{}
	}
	_, action := providerLoginCryptoProtocol(p.protocol)
	callback := p.request.SuccessCallback.String()
	if p.protocol == providerProtocolSAML {
		var ok bool
		callback, ok = samlProviderCallbackURL(p.service.config.Origin, p.request.ProviderID)
		if !ok {
			return identity.ForbiddenError{}
		}
	}
	return p.service.requireProviderLoginBrowserForAction(flow, now, p.browser, callback, remember, action)
}

func (s *ProviderLoginService) requireProviderLoginBrowser(flow session.PreAuthTransaction, now time.Time, browser ProviderLoginBrowser, successCallback string, remember session.RememberPolicy) error {
	return s.requireProviderLoginBrowserForAction(flow, now, browser, successCallback, remember, providerOIDCCallback)
}

func (s *ProviderLoginService) requireProviderLoginBrowserForAction(flow session.PreAuthTransaction, now time.Time, browser ProviderLoginBrowser, successCallback string, remember session.RememberPolicy, action string) error {
	spec, err := flow.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	b, c := spec.Binding, s.config
	i := b.Intent
	if b.ID != browser.FlowID || i.TenantID != c.TenantID || i.Purpose != session.PreAuthSessionIssuance ||
		action == "" || i.Action != action || i.IdentifierBinding != ([32]byte{}) || i.Origin != browser.Origin ||
		i.CallbackURL != successCallback || i.PolicyID != c.PolicyID || i.PolicyVersion != s.policyVersion || i.Remember != remember {
		return identity.ForbiddenError{}
	}
	token, err := session.ParseToken(browser.FlowCookie.Token())
	if err != nil {
		return identity.ForbiddenError{}
	}
	at, err := providerLoginFlowInstant(now, b)
	if err != nil {
		return identity.ForbiddenError{}
	}
	for _, key := range c.FlowKeys {
		digest, err := token.PreAuthDigest(key, b)
		if err == nil && flow.Check(at, b, digest) == nil {
			return nil
		}
	}
	return identity.ForbiddenError{}
}

// providerLoginFlowInstant returns the instant at which a check that read now
// judges the browser's pre-auth flow. Callers read database time or the
// router's application clock, while the flow was issued on the application
// clock of whichever host issued it. A flow stamped up to
// identity.MaximumStampLead ahead of now counts as issued at its stamp, one
// further ahead is refused, and its expiry is never judged earlier than now.
func providerLoginFlowInstant(now time.Time, b session.PreAuthBinding) (time.Time, error) {
	return identity.DeadlineInstant(now, b.IssuedAt)
}

func (p *providerLoginPhase) requestIntent() (identity.RequestIntent, error) {
	if p.member != nil {
		return p.linkRequestIntent()
	}
	flow, err := p.flow.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	profileDigest := p.service.profileDigest
	switch p.protocol {
	case providerProtocolOAuth2:
		profileDigest = p.service.oauthDigest
	case providerProtocolSAML:
		profileDigest = p.service.saml.digest
	}
	b, i, r := flow.Binding, flow.Binding.Intent, p.request
	remember, err := i.Remember.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	// Hash the original session-owned intent and token digest, never the bearer
	// or raw idempotency key. The coordinator separately keys this commitment.
	frame, err := json.Marshal(struct {
		Configuration                       [32]byte
		Request                             identity.CommandID
		Flow                                identity.PreAuthTransactionID
		FlowVersion                         uint64
		Nonce                               [32]byte
		CookieKeyVersion                    uint32
		CookieDigest                        [32]byte
		FlowIssued, FlowExpires             time.Time
		Remember                            session.RememberPolicySpec
		Provider, Domain, Callback, Failure string
		Origin, Network, Device             string
	}{profileDigest, r.CommandID, b.ID, flow.Version, i.Nonce, flow.Cookie.KeyVersion, flow.Cookie.Sum,
		b.IssuedAt, b.ExpiresAt, remember, r.ProviderID, r.Domain, r.SuccessCallback.String(), r.ErrorCallback.String(),
		p.browser.Origin, p.browser.Network.String(), p.browser.Device})
	if err != nil {
		return identity.RequestIntent{}, identity.UnavailableError{}
	}
	defer clear(frame)
	p.intent = sha256.Sum256(frame)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "sso.signin.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.intent[:]}}})
}

func (p *providerLoginPhase) commandBinding(command identity.CommandID) identity.CommandBinding {
	op, c := p.operation(), p.service.config
	binding := identity.CommandBinding{
		CommandID: command, TenantID: c.TenantID, ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(command), AnonymousFlowID: string(p.browser.FlowID), CorrelationID: string(command),
		PolicyID: c.PolicyID, PolicyVersion: p.service.policyVersion,
	}
	if p.member != nil {
		binding.ActorKind = authorization.SubjectUser
		binding.ActorID, binding.UserID, binding.AnonymousFlowID = identity.ActorID(p.member.user), p.member.user, ""
	}
	return binding
}

func (p *providerLoginPhase) requestKeyContext(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if k.Feature != p.registration() || k.Namespace != p.service.config.RequestKeys.Namespace || k.Scope != p.startScope() ||
		k.PolicyVersion != p.service.policyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(k.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(providerLoginStoredRequestKey(k))
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	protocol, _ := providerLoginCryptoProtocol(p.protocol)
	if protocol == "" {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return envelope.NewContext(map[string]string{"profile": "sso-" + protocol + "-login-request-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *providerLoginPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) (wire []byte, err error) {
	defer func() {
		var forbidden identity.ForbiddenError
		p.denied = errors.Is(err, sso.ErrForbidden) || errors.As(err, &forbidden)
	}()
	aad, err := p.requestKeyContext(k)
	if err != nil {
		return nil, err
	}
	fields, ok := intent.Fields()
	if !ok || len(fields) != 1 || !p.matchesIntent(fields[0]) {
		return nil, identity.ForbiddenError{}
	}
	s := p.service
	var now time.Time
	if err := s.router.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, identity.UnavailableError{}
	}
	now = now.UTC()
	if err := p.requireStartBrowser(nil, now); err != nil {
		return nil, err
	}
	directory, err := s.directory.GetDirectoryAuthority(ctx, s.directoryQuery())
	if err != nil {
		return nil, err
	}
	if !directory.Enabled {
		return nil, identity.ForbiddenError{}
	}
	selected, profile, err := p.selectRoute(ctx)
	if err != nil {
		return nil, err
	}
	// Check the complete wire-size bound before reserving an irreversible
	// generation. Real public values use the same fixed base64url length.
	const publicFieldShape = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if p.protocol != providerProtocolSAML {
		shape := providerLoginPublicState{State: publicFieldShape, Challenge: publicFieldShape}
		if p.protocol == "" {
			shape.Nonce = publicFieldShape
		}
		if _, err := profile.authorizationRedirect(shape); err != nil {
			return nil, identity.ForbiddenError{}
		}
	}
	authority, err := s.router.observeProviderLoginAuthority(ctx, selected)
	if err != nil {
		return nil, err
	}
	route, err := selected.Bindings()
	if err != nil {
		return nil, err
	}
	resolved, err := p.request.LoginIntent.RememberPolicy()
	if err != nil {
		return nil, err
	}
	remember, err := resolved.Bindings()
	if err != nil {
		return nil, err
	}
	issued := now.Truncate(time.Second)
	expires := issued.Add(s.config.StateLifetime)
	if p.member == nil {
		flow, err := p.flow.Bindings()
		if err != nil {
			return nil, err
		}
		expires = earlierLoginTime(expires, flow.Binding.ExpiresAt).Truncate(time.Second)
		if !expires.After(now) {
			return nil, identity.ForbiddenError{}
		}
	}
	input := providerLoginStartInput{
		Command: providerLoginStoredCommand(p.commandBinding(k.Admission.CommandID)), Intent: p.intent,
		ProviderID: route.ProviderID, ProviderVersion: route.ProviderVersion, Generation: route.CredentialGeneration,
		RoutePolicy: route.PolicyVersion, Proof: route.Proof.Key,
		RouteObservedAt: route.ObservedAt, RouteValidUntil: route.ValidUntil, Organization: authority.organization,
		GlobalVersion: directory.GlobalVersion, TenantVersion: directory.TenantVersion, MappingVersion: profile.mappingVersion(),
		Issuer: profile.issuer, AuthorizationEndpoint: profile.authorizationEndpoint,
		ClientID: profile.configured.ClientID, ProtocolRedirectURI: profile.protocolRedirectURI(),
		BrowserOrigin: p.browser.Origin, SuccessCallback: p.request.SuccessCallback.String(), ErrorCallback: p.request.ErrorCallback.String(),
		Remember: remember,
		Started:  now, Issued: issued, Expires: expires, Protocol: p.protocol,
		AuthorizationPrompt: profile.configured.AuthorizationOptions.Prompt, AuthorizationLoginHint: profile.configured.AuthorizationOptions.LoginHint,
		UserInfo: optionalOIDCUserInfoSpec(profile.configured.UserInfo),
	}
	if profile.saml != nil {
		input.SAMLOmitRelayState = profile.saml.configured.OmitRelayState
		input.SAMLRequiredAuthenticationContext = profile.saml.configured.RequiredAuthenticationContext
	}
	if p.member != nil {
		if err := p.freezeMember(ctx, &input, now); err != nil {
			return nil, err
		}
	}
	if err := input.payload().validate(); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > providerLoginRequestPlainLimit {
		return nil, identity.UnavailableError{}
	}
	sealed, err := s.config.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: s.config.KeyReference, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err = sealed.MarshalBinary()
	if err != nil || len(wire) > providerLoginRequestWireLimit {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (p *providerLoginPhase) restoreInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) error {
	input, err := p.openOriginalInput(ctx, k, wire)
	if err != nil {
		return err
	}
	if input.Intent != p.intent {
		return identity.ForbiddenError{}
	}
	remember, err := p.request.LoginIntent.RememberPolicy()
	if err != nil {
		return identity.ForbiddenError{}
	}
	rememberSpec, err := remember.Bindings()
	if err != nil || input.Remember != rememberSpec || input.BrowserOrigin != p.browser.Origin ||
		input.SuccessCallback != p.request.SuccessCallback.String() || input.ErrorCallback != p.request.ErrorCallback.String() {
		return identity.ForbiddenError{}
	}
	p.input = &input
	return nil
}

func (p *providerLoginPhase) openOriginalInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (providerLoginStartInput, error) {
	aad, err := p.requestKeyContext(k)
	if err != nil {
		return providerLoginStartInput{}, err
	}
	if len(wire) == 0 || len(wire) > providerLoginRequestWireLimit {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	plain, err := p.service.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	var input providerLoginStartInput
	if err != nil || len(plain) == 0 || len(plain) > providerLoginRequestPlainLimit || json.Unmarshal(plain, &input) != nil {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	want := p.commandBinding(k.Admission.CommandID)
	if input.Protocol != p.protocol || identity.CommandBinding(input.Command) != want || want.ValidateFor(p.operation()) != nil ||
		input.Proof.TenantID != want.TenantID || input.GlobalVersion == 0 || input.TenantVersion == 0 ||
		!input.Issued.Equal(input.Started.Truncate(time.Second)) || !input.Expires.After(input.Started) ||
		input.Expires.After(input.Issued.Add(p.service.config.StateLifetime)) {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	if !p.matchesConfiguredStart(input) {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	if _, err := input.authority(); err != nil {
		return providerLoginStartInput{}, err
	}
	if (input.Link != nil) != (p.member != nil) || input.payload().validate() != nil {
		return providerLoginStartInput{}, identity.ForbiddenError{}
	}
	return input, nil
}

func (p *providerLoginPhase) matchesConfiguredStart(input providerLoginStartInput) bool {
	if p.protocol == providerProtocolSAML {
		if p.service.saml == nil {
			return false
		}
		selected, found := p.service.saml.profiles[input.ProviderID]
		acsURL, valid := samlProviderCallbackURL(selected.TrustedOrigin, string(input.ProviderID))
		return found && valid && selected.OrganizationID == input.Proof.OrganizationID && selected.Domain == input.Proof.Domain &&
			selected.ProviderVersion == input.ProviderVersion && selected.CredentialGeneration == input.Generation &&
			selected.MappingVersion == input.MappingVersion && acsURL == input.ProtocolRedirectURI && input.ClientID == "" &&
			input.authorizationOptions() == (oauth.OIDCAuthorizationOptions{}) && input.UserInfo == nil && input.SAMLOmitRelayState == selected.OmitRelayState && input.SAMLRequiredAuthenticationContext == selected.RequiredAuthenticationContext
	}
	key := providerLoginProfileKey{input.Proof.OrganizationID, input.ProviderID}
	profile, found := p.service.profiles[key]
	if p.protocol == providerProtocolOAuth2 {
		selected, ok := p.service.oauthProfiles[key]
		profile, found = StaticOIDCLoginProfile(selected), ok
	}
	return found && profile.Domain == input.Proof.Domain && profile.ProviderVersion == input.ProviderVersion &&
		profile.CredentialGeneration == input.Generation && profile.MappingVersion == input.MappingVersion &&
		profile.ClientID == input.ClientID && profile.ProtocolRedirectURI == input.ProtocolRedirectURI &&
		profile.AuthorizationOptions == input.authorizationOptions() && input.matchesUserInfoPolicy(profile.UserInfo)
}

func (i providerLoginStartInput) matchesSelectedRoute(route sso.DomainRouteBinding, profile providerLoginProfile) bool {
	omitRelay := profile.saml != nil && profile.saml.configured.OmitRelayState
	requiredContext := ""
	if profile.saml != nil {
		requiredContext = profile.saml.configured.RequiredAuthenticationContext
	}
	return route.Proof.Key == i.Proof && route.ProviderID == i.ProviderID && route.ProviderVersion == i.ProviderVersion &&
		route.CredentialGeneration == i.Generation && route.PolicyVersion == i.RoutePolicy && profile.mappingVersion() == i.MappingVersion &&
		profile.issuer == i.Issuer && profile.authorizationEndpoint == i.AuthorizationEndpoint &&
		profile.configured.AuthorizationOptions == i.authorizationOptions() && i.matchesUserInfoPolicy(profile.configured.UserInfo) && i.SAMLOmitRelayState == omitRelay && i.SAMLRequiredAuthenticationContext == requiredContext
}

func earlierLoginTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
