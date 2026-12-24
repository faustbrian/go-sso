package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso/saml"
)

type providerLoginPayloadConfig struct {
	Envelope                        *envelope.Service
	KeyReference                    string
	Issuer                          *capabilitypg.Issuer
	Codec                           *capabilitypg.IssuancePreparationCodec
	CapabilityIssuer, Audience      string
	StateKeys, PKCEKeys             map[uint32][32]byte
	CurrentStateKey, CurrentPKCEKey uint32
}

type providerLoginPayloadInput struct {
	Command                                                   identity.CommandBinding
	OrganizationID, ProviderID, Issuer, ClientID, RedirectURI string
	ProviderVersion, CredentialGeneration, MappingVersion     uint64
	InputFingerprint                                          [32]byte
	IssuedAt, ExpiresAt                                       time.Time
	BrowserOrigin, SuccessCallback, ErrorCallback             string
	Remember                                                  session.RememberPolicySpec
	Link                                                      *providerLoginMemberIntent `json:",omitempty"`
	Protocol                                                  string                     `json:",omitempty"`
	SAMLOmitRelayState                                        bool                       `json:",omitempty"`
	SAMLRequiredAuthenticationContext                         string                     `json:",omitempty"`
}

type providerLoginMemberIntent struct {
	OriginalSession                                        []identity.FeatureField
	ConsentedAt                                            time.Time
	OrganizationVersion, OrganizationCredentialVersion     uint64
	MembershipVersion, AuthorizationVersion, FactorVersion uint64
}

func (i providerLoginPayloadInput) samlWireRelay(state string) string {
	if i.SAMLOmitRelayState {
		return ""
	}
	return state
}

// These values can originate from separately authenticated envelopes. Compare
// the retained member consent itself, not the address of either projection.
func equalProviderLoginPayloadInput(a, b providerLoginPayloadInput) bool {
	a.IssuedAt, a.ExpiresAt = a.IssuedAt.UTC(), a.ExpiresAt.UTC()
	b.IssuedAt, b.ExpiresAt = b.IssuedAt.UTC(), b.ExpiresAt.UTC()
	aLink, bLink := a.Link, b.Link
	a.Link, b.Link = nil, nil
	return a == b && reflect.DeepEqual(aLink, bLink)
}

func providerExplicitLinkStartOperation() identity.FeatureOperation {
	return kernel.SSOOIDCExplicitLinkStartOperation()
}

// Only immutable columns available after the tenant/key-version/state-digest
// lookup select binding AAD. No inbound issuer, provider or encrypted input is
// needed to locate and authenticate the original row.
type providerLoginRowIdentity struct {
	TenantID                                              identity.TenantID
	OrganizationID, ProviderID                            string
	ProviderVersion, CredentialGeneration, MappingVersion uint64
	StartCommandID                                        identity.CommandID
	IssuedAt, ExpiresAt                                   time.Time
	Protocol                                              string `json:",omitempty"`
}

func (i providerLoginPayloadInput) rowIdentity() providerLoginRowIdentity {
	return providerLoginRowIdentity{TenantID: i.Command.TenantID, OrganizationID: i.OrganizationID,
		ProviderID: i.ProviderID, ProviderVersion: i.ProviderVersion, CredentialGeneration: i.CredentialGeneration,
		MappingVersion: i.MappingVersion, StartCommandID: i.Command.CommandID, IssuedAt: i.IssuedAt, ExpiresAt: i.ExpiresAt, Protocol: i.Protocol}
}

// The omitted discriminator is the only persisted OIDC representation. Keep
// its original JSON and authentication domains readable across this upgrade.
func providerLoginCryptoProtocol(discriminator string) (protocol, callbackPurpose string) {
	switch discriminator {
	case "":
		return "oidc", providerOIDCCallback
	case providerProtocolOAuth2:
		return providerProtocolOAuth2, "identity.sso.oauth-callback"
	case providerProtocolSAML:
		return providerProtocolSAML, "identity.sso.saml-acs"
	default:
		return "", ""
	}
}

type providerLoginPublicState struct {
	State, Nonce, Challenge string
}

type providerLoginPayloadOutput struct {
	State    providerLoginTransactionState
	Issuance capabilitypg.PreparedIssuance
	Risk     risk.PreparedAuthenticationAdmission
}

// These projections deliberately bypass public serialization guards only
// inside the existing encrypted preparation and transaction owners.
type providerLoginStoredAdmission risk.PreparedAuthenticationAdmission
type providerLoginStoredGrant kernel.CapabilityPlan

type providerLoginStoredPlan struct {
	Contributor kernel.ContributorDescriptor
	Grant       providerLoginStoredGrant
}

func (p providerLoginStoredPlan) native() kernel.CapabilityIssuancePlan {
	return kernel.CapabilityIssuancePlan{Contributor: p.Contributor, Grants: []kernel.CapabilityPlan{kernel.CapabilityPlan(p.Grant)}}
}

type providerLoginBindingMetadata struct {
	Schema                      uint8
	Input                       providerLoginPayloadInput
	CallbackCommand             identity.CommandID
	Public                      providerLoginPublicState
	StateKey, PKCEKey           uint32
	StateDigest, PKCECommitment [32]byte
}

func equalProviderLoginBindingMetadata(a, b providerLoginBindingMetadata) bool {
	aInput, bInput := a.Input, b.Input
	a.Input, b.Input = providerLoginPayloadInput{}, providerLoginPayloadInput{}
	return a == b && equalProviderLoginPayloadInput(aInput, bInput)
}

// The callback proof never appears in the public redirect or an indexed
// column. The binding envelope is its retained ciphertext owner; the raw
// verifier is deliberately absent and has a separately erasable envelope.
type providerLoginStoredBinding struct {
	Metadata     providerLoginBindingMetadata
	Plan         providerLoginStoredPlan
	Proof        []byte
	SAMLRedirect string `json:",omitempty"`
}

type providerLoginStoredOutput struct {
	Schema                        uint8
	Generation                    uint64
	Binding, Verifier, Checkpoint []byte
	Plan                          providerLoginStoredPlan
	Admission                     providerLoginStoredAdmission
}

func (providerLoginPayloadConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginPayloadConfig(redacted)")
}

func (providerLoginPayloadInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginPayloadInput(redacted)")
}

func (providerLoginMemberIntent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginMemberIntent(redacted)")
}

func (providerLoginRowIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginRowIdentity(redacted)")
}

func (providerLoginPublicState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginPublicState(redacted)")
}

func (providerLoginStoredBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginStoredBinding(redacted)")
}

func (providerLoginPayloadOutput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.providerLoginPayloadOutput(redacted)")
}

func (i providerLoginPayloadInput) validate() error {
	if (i.SAMLOmitRelayState || i.SAMLRequiredAuthenticationContext != "") && i.Protocol != providerProtocolSAML {
		return identity.ForbiddenError{}
	}
	if i.SAMLRequiredAuthenticationContext != "" && saml.ValidateAuthenticationContextClassRef(i.SAMLRequiredAuthenticationContext) != nil {
		return identity.ForbiddenError{}
	}
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.signin-start", SchemaID: "identity.sso.signin-start.oidc-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	switch i.Protocol {
	case providerProtocolOAuth2:
		if i.Link != nil || i.Command.ActorKind != authorization.SubjectServiceAccount {
			return identity.ForbiddenError{}
		}
		op = kernel.SSOOAuth2SigninStartOperation()
	case providerProtocolSAML:
		if i.Link != nil || i.Command.ActorKind != authorization.SubjectServiceAccount {
			return identity.ForbiddenError{}
		}
		op = kernel.SSOSAMLSigninStartOperation()
	case "":
	default:
		return identity.ForbiddenError{}
	}
	if i.Link != nil {
		op = providerExplicitLinkStartOperation()
	}
	if i.Command.ValidateFor(op) != nil || i.Command.RecordID != string(i.Command.CommandID) || i.InputFingerprint == ([32]byte{}) || i.ProviderVersion == 0 || i.CredentialGeneration == 0 || i.MappingVersion == 0 {
		return identity.ForbiddenError{}
	}
	if i.Link == nil {
		if _, err := identity.ParsePreAuthTransactionID(i.Command.AnonymousFlowID); err != nil {
			return identity.ForbiddenError{}
		}
	} else if i.Command.ActorKind != authorization.SubjectUser || string(i.Command.ActorID) != string(i.Command.UserID) {
		return identity.ForbiddenError{}
	}
	for _, value := range []string{i.OrganizationID, i.ProviderID} {
		if !providerLoginPayloadText(value, 128) {
			return identity.ForbiddenError{}
		}
	}
	if i.Protocol == providerProtocolSAML {
		callback, ok := samlProviderCallbackURL(i.BrowserOrigin, i.ProviderID)
		// Issuer is the exact opaque IdP identity already checked by the
		// installed SAML profile. It is not a URL for native I/O.
		if i.ClientID != "" || !ok || i.RedirectURI != callback ||
			!providerLoginPayloadText(i.Issuer, 1024) {
			return identity.ForbiddenError{}
		}
	} else if !providerLoginVisible(i.ClientID, 1024) || !providerLoginVisible(i.RedirectURI, 2048) ||
		!validProviderLoginCallback(i.RedirectURI) || !providerLoginPayloadIssuer(i.Issuer) {
		return identity.ForbiddenError{}
	}
	if !validProviderLoginOrigin(i.BrowserOrigin) || !validProviderLoginCallback(i.SuccessCallback) || !validProviderLoginCallback(i.ErrorCallback) {
		return identity.ForbiddenError{}
	}
	if _, err := session.NewRememberPolicy(i.Remember); err != nil {
		return identity.ForbiddenError{}
	}
	if !providerLoginPayloadTime(i.IssuedAt) || !providerLoginPayloadTime(i.ExpiresAt) || !i.ExpiresAt.After(i.IssuedAt) || i.ExpiresAt.Sub(i.IssuedAt) > providerLoginMaximumStateLifetime(i.Protocol) {
		return identity.ForbiddenError{}
	}
	if i.Link != nil {
		return i.Link.validate(i.Command, i.IssuedAt, i.ExpiresAt)
	}
	return nil
}

func samlProviderCallbackURL(origin, provider string) (string, bool) {
	if !validSAMLProviderOrigin(origin) || !providerLoginPayloadText(provider, 128) {
		return "", false
	}
	path := "/saml2/" + provider + "/acs"
	if _, err := session.NewFrontchannelCookiePolicy(path); err != nil {
		return "", false
	}
	return origin + path, true
}

func (i providerLoginMemberIntent) validate(binding identity.CommandBinding, issuedAt, expiresAt time.Time) error {
	if i.OrganizationVersion == 0 || i.OrganizationCredentialVersion == 0 || i.MembershipVersion == 0 || i.AuthorizationVersion == 0 || i.FactorVersion == 0 ||
		i.ConsentedAt.IsZero() || i.ConsentedAt.Location() != time.UTC || !i.ConsentedAt.Truncate(time.Second).Equal(issuedAt) || !i.ConsentedAt.Before(expiresAt) {
		return identity.ForbiddenError{}
	}
	original, err := sessionpg.OriginalSessionFromFields(binding.TenantID, binding.UserID, i.OriginalSession)
	if err != nil {
		return identity.ForbiddenError{}
	}
	canonical, err := sessionpg.OriginalSessionFields(original)
	if err != nil || !reflect.DeepEqual(canonical, i.OriginalSession) {
		return identity.ForbiddenError{}
	}
	spec, err := original.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	authority, err := spec.Authority.Bindings()
	if err != nil || authority.Organization.Present || authority.Factor.Present || authority.Passkey.Present {
		return identity.ForbiddenError{}
	}
	if _, continued := original.CredentialContinuation(); continued {
		return identity.ForbiddenError{}
	}
	if _, err := original.CSRFState().Bindings(); err != nil {
		return identity.ForbiddenError{}
	}
	auth := spec.Authentication
	if auth.Kind != session.AuthenticationVerified || auth.Proof.Method != "password" || auth.Proof.Assurance != authentication.AssuranceSingleFactor || auth.Proof.Purpose != "session-issue" {
		return identity.ForbiddenError{}
	}
	// The grant's second-aligned time can precede a real session issued earlier
	// in the same second. Check the authenticated original consent instant.
	// Only a password session reaches here, stamped on an application clock.
	// Exact Lifetime at the consent instant is right only when the same host's
	// clock stamped both; skew between application hosts is not handled here.
	lifetime, err := original.Lifetime(i.ConsentedAt)
	if err != nil || !lifetime.Fresh || expiresAt.After(lifetime.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	policy, err := spec.Remember.Bindings()
	// Session freshness belongs to the original authentication and remember
	// policy, not the historical issuance proof's expiry (session.Lifetime).
	if err != nil || expiresAt.After(auth.Proof.IssuedAt.Add(policy.FreshFor)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func providerLoginPayloadIssuer(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\r\n\t #") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

func providerLoginPayloadTenant(tenant identity.TenantID) bool {
	return (identity.User{ID: "validation", TenantID: tenant, Status: identity.StatusActive, Version: 1}).Validate(tenant) == nil
}

func (r providerLoginRowIdentity) aad() (envelope.Context, error) {
	protocol, _ := providerLoginCryptoProtocol(r.Protocol)
	if protocol == "" || !providerLoginPayloadTenant(r.TenantID) || !providerLoginPayloadText(r.OrganizationID, 128) || !providerLoginPayloadText(r.ProviderID, 128) || r.ProviderVersion == 0 || r.CredentialGeneration == 0 || r.MappingVersion == 0 || !providerLoginPayloadTime(r.IssuedAt) || !providerLoginPayloadTime(r.ExpiresAt) || !r.ExpiresAt.After(r.IssuedAt) || r.ExpiresAt.Sub(r.IssuedAt) > providerLoginMaximumStateLifetime(r.Protocol) {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(r.StartCommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	plain, err := providerLoginPayloadEncode(r)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(plain)
	digest := sha256.Sum256(plain)
	return envelope.NewContext(map[string]string{"profile": "identity-sso-" + protocol + "-login-row-binding-v1", "binding": hex.EncodeToString(digest[:])})
}

func providerLoginPayloadText(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum {
		return false
	}
	for _, ch := range []byte(value) {
		if ch < 0x21 || ch > 0x7e {
			return false
		}
	}
	return true
}

func providerLoginPayloadTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Unix() > 0 && value.Year() <= 9999
}

func providerLoginMaximumStateLifetime(protocol string) time.Duration {
	if protocol == providerProtocolSAML {
		return 5 * time.Minute
	}
	return 10 * time.Minute
}

func (c providerLoginPayloadConfig) ready() bool {
	return c.readyFor("")
}

func (c providerLoginPayloadConfig) readyFor(protocol string) bool {
	return c.Envelope != nil && c.KeyReference != "" && c.Issuer != nil && c.Codec != nil &&
		c.CapabilityIssuer != "" && c.Audience != "" && c.CurrentStateKey != 0 && c.StateKeys[c.CurrentStateKey] != ([32]byte{}) &&
		(protocol == providerProtocolSAML || c.CurrentPKCEKey != 0 && c.PKCEKeys[c.CurrentPKCEKey] != ([32]byte{}))
}

// Generation and complete original input belong to preparation AAD. The
// durable binding uses SQL-observable row identity so the callback can decrypt
// first, then authenticate the retained original input rather than guess it.
func providerLoginPayloadAAD(i providerLoginPayloadInput, purpose string, generation uint64) (envelope.Context, error) {
	if i.validate() != nil || purpose != "output" && purpose != "binding" || purpose == "output" && generation == 0 || purpose == "binding" && generation != 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if purpose == "binding" {
		return i.rowIdentity().aad()
	}
	plain, err := providerLoginPayloadEncode(i)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(plain)
	digest := sha256.Sum256(plain)
	protocol, _ := providerLoginCryptoProtocol(i.Protocol)
	values := map[string]string{"profile": "identity-sso-" + protocol + "-login-" + purpose + "-v1", "binding": hex.EncodeToString(digest[:])}
	if purpose == "output" {
		values["generation"] = strconv.FormatUint(generation, 10)
	}
	aad, err := envelope.NewContext(values)
	if err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return aad, nil
}

// REFERENCE_CONFIGURATION struct:ref.oauth.rp_transaction requires original
// PKCE scope. Hash the complete framed metadata, preserving accepted 2048-byte
// URLs beyond Context's per-value limit without truncation. The commitment is
// excluded because it is subsequently computed over this AAD and the verifier.
func providerLoginVerifierAAD(metadata providerLoginBindingMetadata) (envelope.Context, error) {
	if metadata.Schema != 1 || metadata.Input.Protocol == providerProtocolSAML || metadata.Input.validate() != nil ||
		metadata.StateDigest == ([32]byte{}) || metadata.StateKey == 0 || metadata.PKCEKey == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	metadata.PKCECommitment = [32]byte{}
	plain, err := providerLoginPayloadEncode(metadata)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(plain)
	digest := sha256.Sum256(plain)
	protocol, _ := providerLoginCryptoProtocol(metadata.Input.Protocol)
	return envelope.NewContext(map[string]string{"profile": "identity-sso-" + protocol + "-pkce-metadata-v1", "response_mode": "query", "binding": hex.EncodeToString(digest[:])})
}

// Before any row exists in memory the callback knows only its trusted tenant
// and opaque state. Retained versions permit bounded primary-key lookups; no
// callback-supplied issuer or provider participates in authority selection.
func providerLoginStateDigest(key [32]byte, version uint32, tenant identity.TenantID, state []byte) ([32]byte, error) {
	return providerLoginProtocolStateDigest(key, version, tenant, "", state)
}

func providerLoginProtocolStateDigest(key [32]byte, version uint32, tenant identity.TenantID, discriminator string, state []byte) ([32]byte, error) {
	protocol, purpose := providerLoginCryptoProtocol(discriminator)
	if protocol == "" || key == ([32]byte{}) || version == 0 || !providerLoginPayloadTenant(tenant) || len(state) != 32 {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return providerLoginPayloadMAC(key, version, "identity.sso."+protocol+".state-lookup.v1", []byte(purpose), []byte(tenant), state), nil
}

func providerLoginPayloadMAC(key [32]byte, version uint32, domain string, fields ...[]byte) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, version))
	for _, field := range fields {
		_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(field))))
		_, _ = mac.Write(field)
	}
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}

type providerSAMLRedirectSigner func(context.Context, string, time.Time, string) (url.URL, error)

func (c providerLoginPayloadConfig) generate(ctx context.Context, input providerLoginPayloadInput, generation uint64, admitted risk.PreparedAuthenticationAdmission) ([]byte, error) {
	return c.generateWithSAMLRedirect(ctx, input, generation, admitted, nil)
}

func (c providerLoginPayloadConfig) generateWithSAMLRedirect(ctx context.Context, input providerLoginPayloadInput, generation uint64, admitted risk.PreparedAuthenticationAdmission, sign providerSAMLRedirectSigner) ([]byte, error) {
	if (input.Protocol == providerProtocolSAML) != (sign != nil) {
		return nil, identity.ForbiddenError{}
	}
	if err := providerLoginPayloadContext(ctx); err != nil {
		return nil, err
	}
	if !c.readyFor(input.Protocol) {
		return nil, identity.ForbiddenError{}
	}
	aad, err := providerLoginPayloadAAD(input, "output", generation)
	if err != nil {
		return nil, err
	}
	var state, nonce, rawVerifier [32]byte
	defer clear(state[:])
	defer clear(nonce[:])
	defer clear(rawVerifier[:])
	if _, err := rand.Read(state[:]); err != nil {
		return nil, identity.UnavailableError{}
	}
	if input.Protocol != providerProtocolSAML {
		if _, err := rand.Read(rawVerifier[:]); err != nil {
			return nil, identity.UnavailableError{}
		}
	}
	protocol, callbackPurpose := providerLoginCryptoProtocol(input.Protocol)
	var nonceText string
	if protocol == "oidc" {
		if _, err := rand.Read(nonce[:]); err != nil {
			return nil, identity.UnavailableError{}
		}
		nonceText = base64.RawURLEncoding.EncodeToString(nonce[:])
	}
	callback, err := identity.NewCommandID()
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	digest, err := providerLoginProtocolStateDigest(c.StateKeys[c.CurrentStateKey], c.CurrentStateKey, input.Command.TenantID, input.Protocol, state[:])
	if err != nil {
		return nil, err
	}
	metadata := providerLoginBindingMetadata{Schema: 1, Input: input, CallbackCommand: callback, Public: providerLoginPublicState{State: base64.RawURLEncoding.EncodeToString(state[:]), Nonce: nonceText}, StateKey: c.CurrentStateKey, StateDigest: digest}
	var encryptedVerifier []byte
	if protocol != providerProtocolSAML {
		verifier := base64.RawURLEncoding.AppendEncode(nil, rawVerifier[:])
		defer clear(verifier)
		challenge := sha256.Sum256(verifier)
		metadata.Public.Challenge = base64.RawURLEncoding.EncodeToString(challenge[:])
		metadata.PKCEKey = c.CurrentPKCEKey
		vaad, err := providerLoginVerifierAAD(metadata)
		if err != nil {
			return nil, err
		}
		encryptedVerifier, err = c.seal(ctx, vaad, verifier, 4096)
		if err != nil {
			return nil, err
		}
		metadata.PKCECommitment = providerLoginPayloadMAC(c.PKCEKeys[c.CurrentPKCEKey], c.CurrentPKCEKey, "identity.sso."+protocol+".pkce-verifier.v1", vaad.AdditionalData(), []byte(input.IssuedAt.Format(time.RFC3339Nano)), []byte(input.ExpiresAt.Format(time.RFC3339Nano)), verifier)
	}
	plainMetadata, err := providerLoginPayloadEncode(metadata)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer clear(plainMetadata)
	metadataDigest := sha256.Sum256(plainMetadata)
	b := input.Command
	subject := b.AnonymousFlowID
	if input.Link != nil {
		subject = string(b.UserID)
	}
	issued, err := c.Issuer.Prepare(ctx, b, []capability.Payload{{Version: 1, Issuer: c.CapabilityIssuer, Audiences: []string{c.Audience}, Subject: subject, Tenant: string(b.TenantID), Resource: b.RecordID, CorrelationID: b.CorrelationID, Operation: callbackPurpose, IssuedAt: input.IssuedAt, NotBefore: input.IssuedAt, ExpiresAt: input.ExpiresAt, MaxUses: 1, Caveats: map[string]string{"identity.sso.rp.binding": base64.RawURLEncoding.EncodeToString(metadataDigest[:])}}})
	if err != nil {
		return nil, err
	}
	plan, err := issued.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.RegistrationUserID != "" || plan.ResetRecipientUserID != "" || plan.MagicLinkRecipientUserID != "" || plan.MFAContinuationUserID != "" {
		return nil, identity.ForbiddenError{}
	}
	stored := providerLoginStoredBinding{Metadata: metadata, Plan: providerLoginStoredPlan{Contributor: plan.Contributor, Grant: providerLoginStoredGrant(plan.Grants[0])}}
	if sign != nil {
		// RSA-PSS is randomized. Store one signed URL with the original state
		// rather than signing again when the browser recovers an acknowledgement.
		wireRelay := input.samlWireRelay(metadata.Public.State)
		redirect, err := sign(ctx, "_"+string(input.Command.CommandID), input.IssuedAt, wireRelay)
		if err != nil {
			return nil, err
		}
		stored.SAMLRedirect = redirect.String()
		if _, err := parseRetainedSAMLRedirect(stored.SAMLRedirect, wireRelay); err != nil {
			return nil, err
		}
	}
	defer func() { clear(stored.Proof) }()
	checkpoint, err := c.Codec.CheckpointPreparation(ctx, issued, generation, func(ctx context.Context, index uint16, proof []byte) error {
		if err := providerLoginPayloadContext(ctx); err != nil {
			return err
		}
		if index != 0 || len(stored.Proof) != 0 || len(proof) == 0 || len(proof) > 32768 {
			return identity.ForbiddenError{}
		}
		stored.Proof = bytes.Clone(proof)
		return nil
	})
	if err != nil {
		return nil, err
	}
	plainBinding, err := providerLoginPayloadEncode(stored)
	if err != nil || len(plainBinding) > 49152 {
		clear(plainBinding)
		return nil, identity.UnavailableError{}
	}
	defer clear(plainBinding)
	baad, err := providerLoginPayloadAAD(input, "binding", 0)
	if err != nil {
		return nil, err
	}
	binding, err := c.seal(ctx, baad, plainBinding, 65536)
	if err != nil {
		return nil, err
	}
	out := providerLoginStoredOutput{Schema: 1, Generation: generation, Binding: binding, Verifier: encryptedVerifier, Checkpoint: checkpoint, Plan: stored.Plan, Admission: providerLoginStoredAdmission(admitted)}
	plain, err := providerLoginPayloadEncode(out)
	if err != nil || len(plain) > 768<<10 {
		clear(plain)
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	return c.seal(ctx, aad, plain, 1<<20)
}

func (c providerLoginPayloadConfig) openBinding(ctx context.Context, input providerLoginPayloadInput, wire []byte) (providerLoginStoredBinding, error) {
	if input.validate() != nil {
		return providerLoginStoredBinding{}, identity.ForbiddenError{}
	}
	stored, err := c.openCommittedBinding(ctx, input.rowIdentity(), wire)
	if err != nil {
		return providerLoginStoredBinding{}, err
	}
	if !reflect.DeepEqual(stored.Metadata.Input, input) {
		clear(stored.Proof)
		return providerLoginStoredBinding{}, identity.ForbiddenError{}
	}
	return stored, nil
}

// This authenticates row custody only. A future callback owner still owns
// browser possession, expiry/current authority, one-use state reservation and
// canonical capability validation before any verifier release or exchange.
func (c providerLoginPayloadConfig) openCommittedBinding(ctx context.Context, row providerLoginRowIdentity, wire []byte) (providerLoginStoredBinding, error) {
	fail := func() (providerLoginStoredBinding, error) {
		return providerLoginStoredBinding{}, identity.ForbiddenError{}
	}
	if err := providerLoginPayloadContext(ctx); err != nil {
		return providerLoginStoredBinding{}, err
	}
	if !c.readyFor(row.Protocol) {
		return fail()
	}
	aad, err := row.aad()
	if err != nil {
		return providerLoginStoredBinding{}, err
	}
	plain, err := c.open(ctx, aad, wire, 65536, 49152)
	if err != nil {
		return providerLoginStoredBinding{}, err
	}
	defer clear(plain)
	var stored providerLoginStoredBinding
	if providerLoginPayloadDecode(plain, &stored) != nil {
		clear(stored.Proof)
		return fail()
	}
	if !c.validProviderLoginPendingBinding(row, stored) {
		clear(stored.Proof)
		return fail()
	}
	return stored, nil
}

func (c providerLoginPayloadConfig) restore(ctx context.Context, input providerLoginPayloadInput, generation uint64, wire []byte) (providerLoginPayloadOutput, error) {
	if err := providerLoginPayloadContext(ctx); err != nil {
		return providerLoginPayloadOutput{}, err
	}
	if !c.readyFor(input.Protocol) {
		return providerLoginPayloadOutput{}, identity.ForbiddenError{}
	}
	aad, err := providerLoginPayloadAAD(input, "output", generation)
	if err != nil {
		return providerLoginPayloadOutput{}, err
	}
	plain, err := c.open(ctx, aad, wire, 1<<20, 768<<10)
	if err != nil {
		return providerLoginPayloadOutput{}, err
	}
	defer clear(plain)
	var out providerLoginStoredOutput
	if providerLoginPayloadDecode(plain, &out) != nil || out.Schema != 1 || out.Generation != generation || len(out.Checkpoint) == 0 || len(out.Checkpoint) > 512<<10 ||
		len(out.Verifier) > 4096 || (len(out.Verifier) == 0) != (input.Protocol == providerProtocolSAML) {
		return providerLoginPayloadOutput{}, identity.ForbiddenError{}
	}
	stored, err := c.openBinding(ctx, input, out.Binding)
	if err != nil {
		return providerLoginPayloadOutput{}, err
	}
	defer clear(stored.Proof)
	if !reflect.DeepEqual(stored.Plan, out.Plan) {
		return providerLoginPayloadOutput{}, identity.ForbiddenError{}
	}
	prepared, err := c.Codec.RestorePreparation(ctx, input.Command, generation, out.Plan.native(), out.Checkpoint)
	if err != nil {
		return providerLoginPayloadOutput{}, err
	}
	binding, err := envelope.ParseEnvelope(out.Binding)
	if err != nil {
		return providerLoginPayloadOutput{}, identity.ForbiddenError{}
	}
	var verifier envelope.Envelope
	if input.Protocol != providerProtocolSAML {
		verifier, err = envelope.ParseEnvelope(out.Verifier)
		if err != nil {
			return providerLoginPayloadOutput{}, identity.ForbiddenError{}
		}
	}
	m := stored.Metadata
	state := providerLoginTransactionState{callbackCommand: m.CallbackCommand, stateKey: m.StateKey, pkceKey: m.PKCEKey, stateDigest: m.StateDigest, pkceCommitment: m.PKCECommitment, binding: binding, verifier: verifier, issuedAt: input.IssuedAt, expiresAt: input.ExpiresAt}
	return providerLoginPayloadOutput{State: state, Issuance: prepared, Risk: risk.PreparedAuthenticationAdmission(out.Admission)}, nil
}

// The native redirect owner must still check current preauth possession,
// provider/directory authority and the original exclusive expiry. Decryption
// authenticates original state; it does not refresh that live authority.
func (c providerLoginPayloadConfig) redirectState(ctx context.Context, input providerLoginPayloadInput, persistedBindingEnvelope []byte) (providerLoginPublicState, error) {
	binding, err := c.redirectBinding(ctx, input, persistedBindingEnvelope)
	return binding.Public, err
}

func (c providerLoginPayloadConfig) redirectBinding(ctx context.Context, input providerLoginPayloadInput, persistedBindingEnvelope []byte) (providerLoginBindingMetadata, error) {
	if err := providerLoginPayloadContext(ctx); err != nil {
		return providerLoginBindingMetadata{}, err
	}
	if !c.readyFor(input.Protocol) {
		return providerLoginBindingMetadata{}, identity.ForbiddenError{}
	}
	stored, err := c.openBinding(ctx, input, persistedBindingEnvelope)
	if err != nil {
		return providerLoginBindingMetadata{}, err
	}
	defer clear(stored.Proof)
	return stored.Metadata, nil
}

func (c providerLoginPayloadConfig) samlRedirect(ctx context.Context, input providerLoginPayloadInput, wire []byte) (url.URL, error) {
	if input.Protocol != providerProtocolSAML {
		return url.URL{}, identity.ForbiddenError{}
	}
	stored, err := c.openBinding(ctx, input, wire)
	if err != nil {
		return url.URL{}, err
	}
	defer clear(stored.Proof)
	wireRelay := input.samlWireRelay(stored.Metadata.Public.State)
	return parseRetainedSAMLRedirect(stored.SAMLRedirect, wireRelay)
}

func parseRetainedSAMLRedirect(raw, relayState string) (url.URL, error) {
	const maximumSAMLRedirectBytes = 8192 // Same maximum as sso.ProtocolStartResult.
	if len(raw) == 0 || len(raw) > maximumSAMLRedirectBytes {
		return url.URL{}, identity.ForbiddenError{}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || u.RawFragment != "" || u.RawQuery == "" || u.String() != raw {
		return url.URL{}, identity.ForbiddenError{}
	}
	fields, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return url.URL{}, identity.ForbiddenError{}
	}
	for _, name := range []string{"SAMLRequest", "SigAlg", "Signature"} {
		values := fields[name]
		if len(values) != 1 || values[0] == "" {
			return url.URL{}, identity.ForbiddenError{}
		}
	}
	if relayState == "" {
		if fields.Has("RelayState") {
			return url.URL{}, identity.ForbiddenError{}
		}
	} else if values := fields["RelayState"]; len(values) != 1 || values[0] != relayState {
		return url.URL{}, identity.ForbiddenError{}
	}
	// Only the selected SAML wire engine verifies and signs the binding.
	// This reader checks retained custody, not protocol signature validity.
	const samlRSAPSSSHA256 = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
	if fields.Get("RelayState") != relayState || fields.Get("SigAlg") != samlRSAPSSSHA256 {
		return url.URL{}, identity.ForbiddenError{}
	}
	return *u, nil
}

func (c providerLoginPayloadConfig) seal(ctx context.Context, aad envelope.Context, plain []byte, maximum int) ([]byte, error) {
	sealed, err := c.Envelope.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.KeyReference, Context: aad})
	if err != nil {
		return nil, providerLoginPayloadFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximum {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	if err := providerLoginPayloadContext(ctx); err != nil {
		clear(wire)
		return nil, err
	}
	return wire, nil
}

func (c providerLoginPayloadConfig) open(ctx context.Context, aad envelope.Context, wire []byte, maximumWire, maximumPlain int) ([]byte, error) {
	if len(wire) == 0 || len(wire) > maximumWire {
		return nil, identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	plain, err := c.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil || len(plain) > maximumPlain {
		clear(plain)
		if cancellation := providerLoginPayloadContext(ctx); cancellation != nil {
			return nil, cancellation
		}
		return nil, identity.ForbiddenError{}
	}
	if err := providerLoginPayloadContext(ctx); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

// Private encrypted storage is not HTML. Disabling HTML escaping preserves
// accepted URL/client bytes without multiplying their durable storage budget.
func providerLoginPayloadEncode(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		clear(buffer.Bytes())
		return nil, err
	}
	return buffer.Bytes(), nil
}

func providerLoginPayloadDecode(plain []byte, output any) error {
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil || decoder.Decode(new(any)) != io.EOF {
		return identity.ForbiddenError{}
	}
	return nil
}

func providerLoginPayloadContext(ctx context.Context) error {
	if ctx == nil {
		return identity.ForbiddenError{}
	}
	if ctx.Err() == context.Canceled {
		return identity.CancelledError{}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return identity.DeadlineExceededError{}
	}
	return nil
}

func providerLoginPayloadFailure(ctx context.Context) error {
	if err := providerLoginPayloadContext(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
