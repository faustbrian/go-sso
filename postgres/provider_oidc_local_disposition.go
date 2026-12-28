package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// ProviderOIDCLocalDispositionRequest selects one original token deposit from
// the first rotation/enable/disable/deletion lineage. These command identities
// select retained native proof; they are not caller attestations. Failed names
// only an exact proved noncommit. Unknown COMMIT requires identical arguments.
type ProviderOIDCLocalDispositionRequest struct {
	ProviderID                          sso.ProviderID
	CascadeID                           organization.CascadeID
	Generation                          uint64
	Rotation, Enable, Disable, Callback identity.CommandID
	Failed                              identity.CommandID
}

func (ProviderOIDCLocalDispositionRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.ProviderOIDCLocalDispositionRequest(redacted)"))
}

// MarshalJSON refuses implicit serialization of the exported identifiers.
func (ProviderOIDCLocalDispositionRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// MarshalText refuses implicit serialization of the exported identifiers.
func (ProviderOIDCLocalDispositionRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderOIDCLocalDispositionService selects only local token-ciphertext
// erasure for the first previously enabled static OIDC generation. It borrows
// the original same-primary login owner and provider administration policy.
// It cannot erase a provider credential, acknowledge SSO, settle a provider,
// call an IdP or report remote revocation. Install both disposition phases first.
type ProviderOIDCLocalDispositionService struct {
	provider *ProviderService
	login    *ProviderLoginService
}

// NewProviderOIDCLocalDispositionService selects the existing native owners;
// construction neither opens transport nor reads the database.
func NewProviderOIDCLocalDispositionService(provider *ProviderService, login *ProviderLoginService) (*ProviderOIDCLocalDispositionService, error) {
	if provider == nil || provider.pool == nil || provider.deletion == nil || !providerID(provider.updateOrganization) ||
		login == nil || login.router == nil || login.router.pool != provider.pool || login.config.TenantID != provider.authentication.TenantID {
		return nil, sso.ErrInvalidInput
	}
	copy := *provider
	return &ProviderOIDCLocalDispositionService{provider: &copy, login: login}, nil
}

// CheckReadiness verifies that the token vault's local tombstone references
// provider deletion cascades through a validated foreign key. A host that
// installed ProviderOIDCLocalDispositionStandaloneMigrationSource must apply
// ProviderOIDCLocalDispositionCascadeMigrationSource first; until then this
// returns ErrUnavailable. Erase repeats the check inside its Work.
func (s *ProviderOIDCLocalDispositionService) CheckReadiness(ctx context.Context) error {
	if ctx == nil || s == nil || s.provider == nil || s.provider.pool == nil {
		return sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.provider.config.MaximumDuration)
	defer cancel()
	if err := requireOIDCLocalDispositionCascadeKey(ctx, poolRows{s.provider.pool.Raw()}); err != nil {
		return providerError(ctx, err)
	}
	return nil
}

// oidcLocalDispositionCascadeKeySQL reports whether the tombstone's cascade
// foreign key exists and is validated.
const oidcLocalDispositionCascadeKeySQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_login_token_sets')
 AND conname='provider_login_token_sets_local_disposition_cascade_fk' AND contype='f' AND convalidated)`

func requireOIDCLocalDispositionCascadeKey(ctx context.Context, q ssoDrainQueryer) error {
	var ready bool
	if err := q.scanRow(ctx, oidcLocalDispositionCascadeKeySQL, nil, &ready); err != nil {
		return err
	}
	if !ready {
		return sso.ErrUnavailable
	}
	return nil
}

func (*ProviderOIDCLocalDispositionService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.ProviderOIDCLocalDispositionService(redacted)"))
}
func (*ProviderOIDCLocalDispositionService) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*ProviderOIDCLocalDispositionService) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// Erase requests one native command over the exact retained grant. A committed
// native receipt proves only local disposition; ciphertext absence is never a
// receipt. The original prepared request and canonical journal own exact retry.
func (s *ProviderOIDCLocalDispositionService) Erase(ctx context.Context, r ProviderOIDCLocalDispositionRequest) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if s == nil || s.provider == nil || s.login == nil || r.Generation != 1 {
		return zero, sso.ErrInvalidInput
	}
	parsed, err := s.provider.parseProviderDeletionOrganizationInput(ctx, r.ProviderID, r.CascadeID, r.Generation, 0, r.Failed)
	if err != nil {
		return zero, err
	}
	seen := make(map[identity.CommandID]bool, 4)
	for _, id := range []identity.CommandID{r.Rotation, r.Enable, r.Disable, r.Callback} {
		if _, err := identity.ParseCommandID(string(id)); err != nil || id == r.Failed || seen[id] {
			return zero, sso.ErrInvalidInput
		}
		seen[id] = true
	}
	ctx, cancel := context.WithTimeout(ctx, s.provider.config.MaximumDuration)
	defer cancel()
	admission, err := s.provider.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	p := &oidcLocalDispositionPhase{service: s.provider, login: s.login, admission: admission, request: r,
		raw: raw, failed: r.Failed, scope: sessionpg.SSOProviderDeletionAcknowledgementScope{
			OrganizationID: s.provider.updateOrganization, ProviderID: string(r.ProviderID), CascadeID: parsed, Generation: r.Generation}}
	proof, err := readOIDCLocalDispositionProof(s.provider.pool.Raw().QueryRow(ctx, oidcLocalDispositionScopeSQL, p.args()...))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	p.original = proof
	defer clear(p.original.wire)
	if err := p.authenticateOrigins(ctx); err != nil {
		return zero, err
	}
	result, err := p.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.provider.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func (p *oidcLocalDispositionPhase) args() []any {
	c := p.service.deletion.ConsumerContracts["sso"]
	r := p.request
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), string(r.Rotation), string(r.Enable), string(r.Disable), string(r.Callback),
		int64(c.Version), c.Fingerprint[:]}
}

func (p *oidcLocalDispositionPhase) authenticateOrigins(ctx context.Context) error {
	actor, err := p.admission.session.Session.Bindings()
	if err != nil {
		return sso.ErrForbidden
	}
	operations := []identity.FeatureOperation{
		credentialsOperation(), (&ProviderContributor{enable: &providerEnable{}}).operation(),
		(&ProviderContributor{disable: &providerDisable{}}).operation(), providerDeletionFeatureOperation(),
	}
	ids := []identity.CommandID{p.request.Rotation, p.request.Enable, p.request.Disable, p.original.bindings[3].CommandID}
	for i, b := range p.original.bindings {
		if b.ValidateFor(operations[i]) != nil || b.CommandID != ids[i] || b.TenantID != actor.TenantID ||
			b.ActorKind != authorization.SubjectUser || b.UserID != identity.UserID(b.ActorID) || b.RecordID != p.scope.ProviderID {
			return sso.ErrForbidden
		}
	}
	// Historical actors belong to their immutable native originals, not to
	// the currently authorized administrator. The closed kernel Work witness
	// authenticates their keyed effects, retained plans and exact receipts.
	l := &p.original.login
	l.Row.TenantID, l.Row.OrganizationID, l.Row.ProviderID = actor.TenantID, p.scope.OrganizationID, p.scope.ProviderID
	l.Binding, err = p.login.payload.openProviderLoginProtocolCallbackTerminal(ctx, l.Row, p.original.wire, "")
	if err != nil {
		return providerError(ctx, err)
	}
	defer clear(l.Binding.Proof)
	m := l.Binding.Metadata
	if m.Input.Protocol != "" || m.Input.Link != nil || m.Input.rowIdentity() != l.Row ||
		m.CallbackCommand != p.request.Callback || p.original.callback != p.request.Callback ||
		m.StateKey != p.original.stateKey || m.PKCEKey != p.original.pkceKey ||
		!hmac.Equal(m.StateDigest[:], p.original.stateDigest[:]) || !hmac.Equal(m.PKCECommitment[:], p.original.pkceCommitment[:]) {
		return sso.ErrForbidden
	}
	b := providerLoginTokenCallback(m.Input, m.CallbackCommand)
	op := providerLoginCallbackPayloadOperation(m.Input)
	if b.ValidateFor(op) != nil {
		return sso.ErrForbidden
	}
	p.original.callbackBinding = b
	p.original.startBinding = m.Input.Command
	return nil
}

type oidcLocalDispositionProof struct {
	state, event                string
	deadline                    time.Time
	originalHold, currentHold   uint64
	digest                      [32]byte
	bindings                    [4]identity.CommandBinding
	journal                     [5][32]byte
	login                       providerLoginCallbackLookup
	callbackGeneration          uint64
	disposition                 []byte
	callback                    identity.CommandID
	callbackBinding             identity.CommandBinding
	startBinding                identity.CommandBinding
	wire                        []byte
	stateKey, pkceKey           uint32
	stateDigest, pkceCommitment [32]byte
}

type oidcLocalDispositionScanner interface{ Scan(...any) error }

func readOIDCLocalDispositionProof(row oidcLocalDispositionScanner) (oidcLocalDispositionProof, error) {
	var out oidcLocalDispositionProof
	var originalHold, currentHold, mapping, generation, startCommand, callbackCommand string
	var digest, rotation, enabled, disabled, deleted, wire, stateDigest, pkce, j0, j1, j2, j3, j4 []byte
	var key int64
	var pkceKey *int64
	l := &out.login
	err := row.Scan(&out.state, &digest, &out.event, &out.deadline, &originalHold, &currentHold,
		&rotation, &enabled, &disabled, &deleted, &wire, &startCommand, &callbackCommand,
		&l.Row.IssuedAt, &l.Row.ExpiresAt, &l.CompletedAt, &key, &stateDigest, &pkceKey, &pkce, &generation, &mapping,
		&j0, &j1, &j2, &j3, &j4, &out.disposition)
	if err != nil {
		return out, err
	}
	// WorkRows accepts closed scalar destinations, not named string types.
	// Parse the exact native identities only after the protected scan succeeds.
	l.Row.StartCommandID, err = identity.ParseCommandID(startCommand)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	out.callback, err = identity.ParseCommandID(callbackCommand)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	if len(digest) != 32 || !validProviderDeletionSettlementEvent(out.event) || out.deadline.IsZero() ||
		(out.state != "retained" && out.state != "erased-local") || l.CompletedAt == nil || key < 1 || key > 4294967295 ||
		pkceKey == nil || *pkceKey < 1 || *pkceKey > 4294967295 || len(stateDigest) != 32 || len(pkce) != 32 {
		return out, sso.ErrUnavailable
	}
	for i, source := range [][]byte{rotation, enabled, disabled, deleted} {
		var stored providerStoredBinding
		if json.Unmarshal(source, &stored) != nil {
			return out, sso.ErrUnavailable
		}
		out.bindings[i] = identity.CommandBinding(stored)
	}
	for i, source := range [][]byte{j0, j1, j2, j3, j4} {
		if len(source) != 32 {
			return out, sso.ErrUnavailable
		}
		copy(out.journal[i][:], source)
	}
	for _, item := range []struct {
		text  string
		value *uint64
	}{
		{originalHold, &out.originalHold}, {currentHold, &out.currentHold}, {generation, &out.callbackGeneration}, {mapping, &l.Row.MappingVersion},
	} {
		value, err := strconv.ParseUint(item.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != item.text {
			return out, sso.ErrUnavailable
		}
		*item.value = value
	}
	copy(out.digest[:], digest)
	out.stateKey, out.pkceKey = uint32(key), uint32(*pkceKey)
	copy(out.stateDigest[:], stateDigest)
	copy(out.pkceCommitment[:], pkce)
	l.Row.ProviderVersion, l.Row.CredentialGeneration = 3, 1
	l.Row.IssuedAt, l.Row.ExpiresAt = l.Row.IssuedAt.UTC(), l.Row.ExpiresAt.UTC()
	completed := l.CompletedAt.UTC()
	if completed.Before(l.Row.IssuedAt) || !completed.Before(l.Row.ExpiresAt) {
		return out, sso.ErrUnavailable
	}
	l.CompletedAt = &completed
	out.wire = wire
	return out, nil
}

// This scope is deliberately not the never-enabled credential-retirement
// scope. Native v3 callback custody can drain at disabled v4, but cannot obtain
// its provider Work fence after the admitted v5 deletion writer commits.
const oidcLocalDispositionScopeSQL = `SELECT v.local_disposition,
 COALESCE(sha256(v.token_ciphertext),v.local_disposition_ciphertext_digest),c.trigger_event_id,c.deadline,
 c.legal_hold_version::text,p.deletion_legal_hold_version::text,r.binding,en.binding,di.binding,de.binding,
 l.binding_envelope,l.start_command_id,l.callback_command_id,l.issued_at,l.expires_at,l.completed_at,
 l.state_key_version,l.state_digest,l.pkce_key_version,l.pkce_commitment,v.callback_generation::text,v.mapping_version::text,
 sha256(jr.result),sha256(je.result),sha256(jd.result),sha256(jc.result),sha256(jdel.result),v.local_disposition_command_id
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects de ON de.command_id=c.command_id AND (de.tenant_id,de.organization_id,de.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 JOIN sso_providers.credential_effects r ON (r.tenant_id,r.organization_id,r.provider_id)=(p.tenant_id,p.organization_id,p.provider_id) AND r.command_id=$6 AND r.generation=1
 JOIN sso_providers.command_effects en ON (en.tenant_id,en.organization_id,en.provider_id)=(p.tenant_id,p.organization_id,p.provider_id) AND en.command_id=$7
 JOIN sso_providers.enable_receipts er ON er.command_id=en.command_id
 JOIN sso_providers.command_effects di ON (di.tenant_id,di.organization_id,di.provider_id)=(p.tenant_id,p.organization_id,p.provider_id) AND di.command_id=$8
 JOIN sso_providers.provider_login_dispositions d ON d.command_id=di.command_id AND (d.tenant_id,d.organization_id,d.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_login_token_sets v ON (v.tenant_id,v.organization_id,v.provider_id)=(p.tenant_id,p.organization_id,p.provider_id) AND v.callback_command_id=$9
 JOIN sso_providers.login_transactions l ON (l.tenant_id,l.organization_id,l.provider_id,l.start_command_id,l.callback_command_id)=
 (v.tenant_id,v.organization_id,v.provider_id,v.start_command_id,v.callback_command_id)
 JOIN identity.commands jr ON jr.command_id=decode(translate(r.command_id,'-_','+/')||'==','base64') AND jr.tenant_id=p.tenant_id AND jr.purpose='identity.sso.provider.credentials-rotate' AND jr.state='committed'
 JOIN identity.commands je ON je.command_id=decode(translate(en.command_id,'-_','+/')||'==','base64') AND je.tenant_id=p.tenant_id AND je.purpose='identity.sso.provider.enable' AND je.state='committed'
 JOIN identity.commands jd ON jd.command_id=decode(translate(di.command_id,'-_','+/')||'==','base64') AND jd.tenant_id=p.tenant_id AND jd.purpose='identity.sso.provider.disable' AND jd.state='committed'
 JOIN identity.commands jc ON jc.command_id=v.origin_command_id AND jc.tenant_id=p.tenant_id AND jc.purpose='identity.sso.oidc-callback' AND jc.state='committed' AND jc.preparation_started_generation=v.callback_generation
 JOIN identity.commands jdel ON jdel.command_id=decode(translate(de.command_id,'-_','+/')||'==','base64') AND jdel.tenant_id=p.tenant_id AND jdel.purpose='identity.sso.provider.delete' AND jdel.state='committed'
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.protocol='oidc' AND NOT p.enabled
 AND p.metadata_version=5 AND p.enablement_credential_generation IS NULL AND p.deletion_cascade_id=$4
 AND c.aggregate_version=5 AND c.state='pending' AND c.manifest_version='identity-lifecycle-consumers-v1'
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.trigger_schema_version=1
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold AND p.deletion_legal_hold_version>=c.legal_hold_version
 AND clock_timestamp()>=c.requested_at AND clock_timestamp()<c.deadline
 AND u.consumer_id='sso' AND u.state='pending' AND u.contract_version=$10 AND u.contract_fingerprint=$11
 AND d.provider_version=3 AND d.mode='drain' AND er.mapping_version=v.mapping_version
 AND v.provider_version=3 AND v.credential_generation=1 AND v.token_version=1 AND v.origin_operation='identity.sso.oidc-callback'
 AND v.origin_command_id=decode(translate($9,'-_','+/')||'==','base64')
 AND l.protocol='oidc' AND l.provider_version=3 AND l.credential_generation=1 AND l.mapping_version=v.mapping_version
 AND l.completed_at IS NOT NULL AND l.verifier_envelope IS NULL
 AND (v.local_disposition='retained' OR (v.local_disposition='erased-local'
  AND v.local_disposition_cascade_id=$4 AND v.local_disposition_generation=$5::numeric))`
