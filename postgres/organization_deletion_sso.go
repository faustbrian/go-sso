package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// SSOOrganizationDeletionPendingReason names what keeps the sso consumer of
// an organization deletion from acknowledging. It is the deletion's pending
// state, unrelated to a legal hold.
type SSOOrganizationDeletionPendingReason string

const (
	// SSOOrganizationDeletionPendingLogin means a login transaction of the
	// organization is open and unexpired. Once it expires no callback can
	// complete it, and the next settlement retires it.
	SSOOrganizationDeletionPendingLogin SSOOrganizationDeletionPendingReason = "login-transaction"
	// SSOOrganizationDeletionPendingLogoutSubject means a SAML logout subject
	// still routes an IdP logout to a live session. The next settlement after
	// the session is finally revoked or expires retires it.
	SSOOrganizationDeletionPendingLogoutSubject SSOOrganizationDeletionPendingReason = "saml-logout-subject"
	// SSOOrganizationDeletionPendingDirectorySync means a directory sync
	// generation of the organization is still running.
	SSOOrganizationDeletionPendingDirectorySync SSOOrganizationDeletionPendingReason = "directory-sync"
	// SSOOrganizationDeletionPendingRemoteRevocation means a token set is
	// retained at a provider opted into grant revocation. The consumer leaves
	// it and the provider's credential in place, because revocation needs
	// both, and does not revoke yet.
	SSOOrganizationDeletionPendingRemoteRevocation SSOOrganizationDeletionPendingReason = "remote-revocation"
)

// SSOOrganizationDeletionScope is the admitted organization deletion, as the
// host reads it from its closure owner. EventProfile and EventID are the
// admission event every acknowledgement cites.
type SSOOrganizationDeletionScope struct {
	TenantID       identity.TenantID
	OrganizationID string
	CascadeID      identity.CascadeID
	Generation     uint64
	EventProfile   identity.LifecycleEventProfileV1
	EventID        string
}

// SSOOrganizationDeletionConfig selects the composed sso custody, the
// acknowledgement schema and the consumer's own evidence keys.
// ProviderCredentials, DomainChallenges and DomainChallengeGenerations name
// composed features: their table must exist. A present table is swept
// whether or not its feature is composed. SessionSchema names the session
// owner's schema, required with composed SAML logout subjects: a subject is
// retired once that schema's session is finally revoked.
// RevocableProviders lists the providers the host opted into grant
// revocation; their OAuth2 grants, the only ones revocation can send, and
// their credentials stay for revocation. Every other token set, at those
// providers or any other, is erased and recorded as an unsupported external
// operation.
type SSOOrganizationDeletionConfig struct {
	Custody                    ProviderDeletionSSOCustody
	ProviderCredentials        bool
	DomainChallenges           bool
	DomainChallengeGenerations bool
	Schema                     string
	SessionSchema              string
	RevocableProviders         []ProviderGrantRevocationEndpoint
	CurrentKeyVersion          uint32
	RetainedKeys               map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	MaximumDuration            time.Duration
}

func (SSOOrganizationDeletionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.SSOOrganizationDeletionConfig(redacted)"))
}
func (SSOOrganizationDeletionConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.SSOOrganizationDeletionConfig(redacted)")
}
func (SSOOrganizationDeletionConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOOrganizationDeletionConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOOrganizationDeletionResult is either pending, with its reasons and no
// acknowledgement, or the sealed acknowledgement to pass to the closure owner
// in the same transaction.
type SSOOrganizationDeletionResult struct {
	Pending         []SSOOrganizationDeletionPendingReason
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format redacts the evidence keys.
func (*SSOOrganizationDeletion) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sso.postgres.SSOOrganizationDeletion(redacted)"))
}
func (*SSOOrganizationDeletion) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (*SSOOrganizationDeletion) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOOrganizationDeletion is the "sso" consumer of organization deletion. It
// runs as the system, without an administrator: archive has already denied
// the organization's local authority. It crypto-erases the organization's
// enterprise token sets and deletes the credentials of its providers without
// revocation, deletes its legacy domain challenges, erases the
// capability envelope of every retained domain challenge generation, and
// retires its open SAML IdP confirmations and logout requests, its expired
// login transactions, and the SAML logout subjects of expired or finally
// revoked sessions. Enforcement policies stay: they are organization
// configuration without personal data, and archive makes them inert.
type SSOOrganizationDeletion struct {
	config    SSOOrganizationDeletionConfig
	table     string
	revocable map[[2]string]bool
}

const ssoOrganizationDeletionConsumerID = "sso"

// ssoOrganizationDeletionContractVersion is the consumer contract every
// acknowledgement carries. The closure owner does not freeze a per-consumer
// contract, so it is fixed at 1; a changed contract is a new version here.
const ssoOrganizationDeletionContractVersion = 1

// NewSSOOrganizationDeletion validates the configuration without I/O.
func NewSSOOrganizationDeletion(config SSOOrganizationDeletionConfig) (*SSOOrganizationDeletion, error) {
	if !config.Custody.valid() || !ssoAcknowledgementSchemaPattern.MatchString(config.Schema) || config.CurrentKeyVersion == 0 ||
		len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute ||
		config.DomainChallengeGenerations && !config.DomainChallenges ||
		config.Custody.SAMLLogoutSubjects != ssoAcknowledgementSchemaPattern.MatchString(config.SessionSchema) {
		return nil, sso.ErrInvalidInput
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, sso.ErrInvalidInput
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, sso.ErrInvalidInput
	}
	config.RetainedKeys = keys
	if len(config.RevocableProviders) > 0 && !(config.Custody.TokenVault && config.Custody.GrantFences && config.Custody.GrantRevocationReceipts) {
		return nil, sso.ErrInvalidInput
	}
	revocable := make(map[[2]string]bool, len(config.RevocableProviders))
	for _, p := range config.RevocableProviders {
		if p.OrganizationID == "" || p.ProviderID == "" {
			return nil, sso.ErrInvalidInput
		}
		revocable[[2]string{string(p.OrganizationID), string(p.ProviderID)}] = true
	}
	return &SSOOrganizationDeletion{config: config, revocable: revocable,
		table: pgx.Identifier{config.Schema, "sso_organization_deletion_acknowledgements"}.Sanitize()}, nil
}

// CheckReadiness verifies the composed custody, the organization-deleted
// erasure reason, the domain challenge erasure when composed, and the
// acknowledgement table. ErrUnavailable means deployment and composition
// disagree. Settle repeats the verification in the caller's transaction.
func (s *SSOOrganizationDeletion) CheckReadiness(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	if ctx == nil || s == nil || q == nil {
		return sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.verify(ctx, poolRows{q}); err != nil {
		return storeError(ctx, err)
	}
	return nil
}

// ssoOrganizationDeletionStorage is what verification found present and
// therefore sweeps. A table present in the deployment is swept even when its
// feature is not composed; an absent table of an uncomposed feature has
// nothing to sweep; a composed feature's absent table is unavailable.
type ssoOrganizationDeletionStorage struct {
	credentials, challenges, generations bool
}

const ssoOrganizationDeletionReadySQL = `SELECT
 (NOT $1 OR EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_login_token_sets')
  AND conname='provider_login_token_sets_erasure_check' AND position('organization-deleted' IN pg_catalog.pg_get_constraintdef(oid))>0)),
 pg_catalog.to_regclass('sso_providers.credentials') IS NOT NULL,
 pg_catalog.to_regclass('sso.domain_challenges') IS NOT NULL,
 pg_catalog.to_regclass('sso.domain_challenge_generation_history') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('sso.domain_challenge_generation_history')
  AND attname='capability_erasure_source' AND NOT attisdropped),
 pg_catalog.to_regclass($2) IS NOT NULL`

func (s *SSOOrganizationDeletion) verify(ctx context.Context, q ssoDrainQueryer) (ssoOrganizationDeletionStorage, error) {
	var found ssoOrganizationDeletionStorage
	// The provider custody follows its exact declaration, except the
	// credential table, which follows the storage-applicability rule below.
	for _, t := range s.config.Custody.tables() {
		if t.table == "sso_providers.credentials" {
			continue
		}
		var present, column bool
		if err := q.scanRow(ctx, `SELECT to_regclass($1) IS NOT NULL,
 $2='' OR EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass($1) AND attname=$2 AND NOT attisdropped)`,
			[]any{t.table, t.column}, &present, &column); err != nil {
			return found, err
		}
		if present != t.composed || (t.composed && !column) {
			return found, sso.ErrUnavailable
		}
	}
	var erasure, erasable, acknowledgements bool
	if err := q.scanRow(ctx, ssoOrganizationDeletionReadySQL, []any{s.config.Custody.TokenVault, s.table},
		&erasure, &found.credentials, &found.challenges, &found.generations, &erasable, &acknowledgements); err != nil {
		return found, err
	}
	if !erasure || !acknowledgements ||
		s.config.ProviderCredentials && !found.credentials ||
		s.config.DomainChallenges && !found.challenges ||
		s.config.DomainChallengeGenerations && !found.generations ||
		found.generations && !erasable {
		return found, sso.ErrUnavailable
	}
	if len(s.revocable) > 0 {
		// Plan the kept-for-revocation join against the migrated schema, so
		// a deployment missing a column it reads, such as the provider
		// protocol OAuth2 adds, fails here rather than in Settle.
		var compiled bool
		if err := q.scanRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v WHERE false AND `+
			ssoOrganizationDeletionKeptSQL("v", "$1")+`)`, []any{[]string{}}, &compiled); err != nil || !compiled {
			return found, sso.ErrUnavailable
		}
		var widened bool
		if err := q.scanRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_grant_revocation_receipts')
 AND conname='provider_grant_revocation_receipts_attempt_purpose_check'
 AND position('identity.sso.organization-deletion.revoke-grant' IN pg_catalog.pg_get_constraintdef(oid))>0)`, nil, &widened); err != nil {
			return found, err
		}
		if !widened {
			return found, sso.ErrUnavailable
		}
	}
	if s.config.Custody.SAMLLogoutSubjects {
		var final, basis bool
		if err := q.scanRow(ctx, ssoSessionRevocationFinalSQL, []any{s.config.SessionSchema}, &final); err != nil {
			return found, err
		}
		if err := q.scanRow(ctx, ssoSubjectRetirementBasisReadySQL, nil, &basis); err != nil {
			return found, err
		}
		if !final || !basis {
			return found, sso.ErrUnavailable
		}
	}
	return found, nil
}

// Settle runs in the caller's transaction, which also commits the closure
// owner's acknowledgement. Commit it whether the result is pending or not:
// the erasure is idempotent progress. A settled scope returns its original
// acknowledgement. Settle never calls an identity provider.
func (s *SSOOrganizationDeletion) Settle(ctx context.Context, tx pgx.Tx, scope SSOOrganizationDeletionScope) (SSOOrganizationDeletionResult, error) {
	var zero SSOOrganizationDeletionResult
	source, ok := ssoOrganizationDeletionSource(ctx, scope)
	if s == nil || tx == nil || !ok {
		return zero, sso.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	q := poolRows{tx}
	storage, err := s.verify(call, q)
	if err != nil {
		return zero, storeError(call, err)
	}
	if ack, err := s.read(call, tx, scope); err == nil {
		return SSOOrganizationDeletionResult{Acknowledgement: ack}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return zero, storeError(call, err)
	}
	// Serialize with concurrent provider writes of the organization.
	if _, err := tx.Exec(call, `SELECT 1 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`,
		string(scope.TenantID), scope.OrganizationID); err != nil {
		return zero, storeError(call, err)
	}
	if err := s.erase(call, tx, scope, source, storage); err != nil {
		return zero, storeError(call, err)
	}
	pending, grants, err := s.remaining(call, tx, scope, source)
	if err != nil {
		return zero, storeError(call, err)
	}
	if len(pending) > 0 {
		return SSOOrganizationDeletionResult{Pending: pending}, nil
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, storeError(call, err)
	}
	ack, err := s.seal(scope, grants, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	tag, err := tx.Exec(call, `INSERT INTO `+s.table+` (tenant_id,organization_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7)`, string(scope.TenantID), scope.OrganizationID, string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), time.UnixMicro(ack.Record().OccurredAtMicroseconds).UTC(), int64(s.config.CurrentKeyVersion), wire)
	if err != nil {
		return zero, storeError(call, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, sso.ErrUnavailable
	}
	return SSOOrganizationDeletionResult{Acknowledgement: ack}, nil
}

func (s *SSOOrganizationDeletion) erase(ctx context.Context, tx pgx.Tx, scope SSOOrganizationDeletionScope, source []byte, storage ssoOrganizationDeletionStorage) error {
	tenant, org := string(scope.TenantID), scope.OrganizationID
	c := s.config.Custody
	// A revocable grant is erased once its one revocation attempt settled
	// without acknowledgement; an acknowledged one is already removed.
	attempted := ""
	if c.GrantRevocationReceipts {
		attempted = ` OR EXISTS(SELECT 1 FROM sso_providers.provider_grant_revocation_receipts r
  WHERE r.tenant_id=provider_login_token_sets.tenant_id
  AND r.callback_command_id=decode(translate(provider_login_token_sets.callback_command_id,'-_','+/')||'==','base64')
  AND r.token_version=provider_login_token_sets.token_version AND r.outcome<>'acknowledged')`
	}
	keepForRevocation, credentialArgs := "", []any{tenant, org}
	if c.TokenVault {
		credentialArgs = append(credentialArgs, s.revocableIn(org))
		keepForRevocation = ` AND NOT EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v
 WHERE v.tenant_id=k.tenant_id AND v.organization_id=k.organization_id AND v.provider_id=k.provider_id AND v.token_ciphertext IS NOT NULL
 AND ` + s.keptSQL("v", "$3") + `)`
	}
	statements := []struct {
		on   bool
		sql  string
		args []any
	}{
		{c.TokenVault, `UPDATE sso_providers.provider_login_token_sets
 SET local_disposition='erased',erasure_ciphertext_digest=sha256(token_ciphertext),token_ciphertext=NULL,
 erasure_reason='organization-deleted',erasure_source=$3,erasure_at=clock_timestamp()
 WHERE tenant_id=$1 AND organization_id=$2 AND local_disposition='retained'
 AND (NOT ` + s.keptSQL("provider_login_token_sets", "$4") + attempted + `)`,
			[]any{tenant, org, source, s.revocableIn(org)}},
		// A provider opted into revocation keeps its credential while it has
		// a retained token set: revocation authenticates with it.
		{storage.credentials, `DELETE FROM sso_providers.credentials k WHERE tenant_id=$1 AND organization_id=$2` + keepForRevocation, credentialArgs},
		{c.SAMLIDPConfirmations, `UPDATE sso_providers.saml_idp_confirmations
 SET retired_at=GREATEST(clock_timestamp(),issued_at),retirement_command_id=$3,binding_envelope=NULL,
 confirmation_key_version=NULL,browser_digest=NULL,form_digest=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL AND retired_at IS NULL`, []any{tenant, org, source}},
		{c.SAMLLogoutRequests, `UPDATE sso_providers.saml_logout_requests
 SET retired_at=clock_timestamp(),retirement_command_id=$3,retirement_cascade_id=$3,request_envelope=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND retired_at IS NULL`, []any{tenant, org, source}},
		{storage.challenges, `DELETE FROM sso.domain_challenges WHERE tenant_id=$1 AND organization_id=$2`, []any{tenant, org}},
		// An expired login can no longer be completed by its callback, whose
		// commit needs the login unexpired; retiring it drops the PKCE
		// verifier and replaces the sealed binding with a deletion marker.
		{c.LoginTransactions, `UPDATE sso_providers.login_transactions
 SET completed_at=GREATEST(clock_timestamp(),issued_at),verifier_envelope=NULL,binding_envelope=$3
 WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL AND expires_at<=clock_timestamp()`,
			[]any{tenant, org, ssoOrganizationDeletionLoginMarker(source)}},
		// A subject whose session expired or is finally revoked routes no
		// logout to a session any more.
		{c.SAMLLogoutSubjects, `UPDATE sso_providers.saml_logout_subjects s
 SET retired_at=GREATEST(clock_timestamp(),issued_at),retirement_command_id=$3,retirement_cascade_id=$3,
 retirement_basis=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'revoked' END,
 match_key_version=NULL,subject_digest=NULL,session_index_digest=NULL,subject_envelope=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND retired_at IS NULL AND (expires_at<=clock_timestamp()
  OR EXISTS(SELECT 1 FROM ` + pgx.Identifier{s.config.SessionSchema}.Sanitize() + `.sessions x
   WHERE x.tenant_id=s.tenant_id AND x.user_id=s.user_id AND x.session_id=s.session_id AND x.state='revoked'))`,
			[]any{tenant, org, source}},
		{storage.generations, `UPDATE sso.domain_challenge_generation_history
 SET capability_envelope=NULL,capability_erasure_source=$3,capability_erased_at=clock_timestamp()
 WHERE tenant_id=$1 AND organization_id=$2 AND capability_envelope IS NOT NULL`, []any{tenant, org, source}},
	}
	for _, st := range statements {
		if !st.on {
			continue
		}
		if _, err := tx.Exec(ctx, st.sql, st.args...); err != nil {
			return err
		}
	}
	return nil
}

// keptSQL is ssoOrganizationDeletionKeptSQL when the host opted providers
// into revocation, which composes OAuth2, and false otherwise: no grant is
// kept, and a graph without OAuth2 is never asked for its columns.
func (s *SSOOrganizationDeletion) keptSQL(table, providers string) string {
	if len(s.revocable) == 0 {
		return "(false AND cardinality(" + providers + "::text[])=0)"
	}
	return ssoOrganizationDeletionKeptSQL(table, providers)
}

// ssoOrganizationDeletionKeptSQL is the predicate for a token set, named by
// table, that the deletion keeps for revocation: an OAuth2 grant at a
// provider listed in the text[] parameter, issued under the provider's
// current enabled installation and credential, the only epoch revocation can
// authenticate with. A grant from an earlier epoch can never be revoked, so
// it is erased like any other.
func ssoOrganizationDeletionKeptSQL(table, providers string) string {
	return `(` + table + `.provider_id=ANY(` + providers + `::text[]) AND ` + table + `.origin_operation='identity.sso.oauth-callback'
 AND EXISTS(SELECT 1 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id)
  WHERE p.tenant_id=` + table + `.tenant_id AND p.organization_id=` + table + `.organization_id AND p.provider_id=` + table + `.provider_id` +
		providerGrantRevocationEpochConditions(table+".provider_version", table+".credential_generation", table+".mapping_version",
			"sha256(convert_to("+table+".issuer,'UTF8'))") + `))`
}

// ssoOrganizationDeletionGrantsSQL reports whether a grant is still kept
// for revocation, and whether this deletion erased a token set whose
// revocation attempt settled without acknowledgement ($5, when receipts are
// composed) or one it never attempted. The classification reads the
// receipts, not the live installation, which the same settlement may
// already have removed.
func ssoOrganizationDeletionGrantsSQL(receipts bool, kept string) string {
	attempted := `false`
	if receipts {
		attempted = `EXISTS(SELECT 1 FROM sso_providers.provider_grant_revocation_receipts r WHERE r.tenant_id=v.tenant_id
  AND r.callback_command_id=decode(translate(v.callback_command_id,'-_','+/')||'==','base64')
  AND r.token_version=v.token_version AND r.attempt_purpose='identity.sso.organization-deletion.revoke-grant')`
	}
	return `SELECT
 EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=$1 AND v.organization_id=$2
  AND v.token_ciphertext IS NOT NULL AND ` + kept + `),
 EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=$1 AND v.organization_id=$2
  AND v.local_disposition='erased' AND v.erasure_reason='organization-deleted' AND v.erasure_source=$3 AND NOT ` + attempted + `),
 EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=$1 AND v.organization_id=$2
  AND v.local_disposition='erased' AND v.erasure_reason='organization-deleted' AND v.erasure_source=$3 AND ` + attempted + `)`
}

// ssoOrganizationDeletionGrantOutcome is what the erased remote grants leave
// for the acknowledgement.
type ssoOrganizationDeletionGrantOutcome int

const (
	ssoOrganizationDeletionGrantsSettled ssoOrganizationDeletionGrantOutcome = iota
	ssoOrganizationDeletionGrantsUnsupported
	ssoOrganizationDeletionGrantsUnknown
)

func (s *SSOOrganizationDeletion) remaining(ctx context.Context, tx pgx.Tx, scope SSOOrganizationDeletionScope, source []byte) ([]SSOOrganizationDeletionPendingReason, ssoOrganizationDeletionGrantOutcome, error) {
	tenant, org := string(scope.TenantID), scope.OrganizationID
	c := s.config.Custody
	checks := []struct {
		on     bool
		reason SSOOrganizationDeletionPendingReason
		sql    string
	}{
		{c.LoginTransactions, SSOOrganizationDeletionPendingLogin, `SELECT EXISTS(SELECT 1 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND organization_id=$2 AND completed_at IS NULL)`},
		{c.SAMLLogoutSubjects, SSOOrganizationDeletionPendingLogoutSubject, `SELECT EXISTS(SELECT 1 FROM sso_providers.saml_logout_subjects WHERE tenant_id=$1 AND organization_id=$2 AND retired_at IS NULL)`},
		{c.DirectorySync, SSOOrganizationDeletionPendingDirectorySync, `SELECT EXISTS(SELECT 1 FROM sso_providers.directory_sync_generations WHERE tenant_id=$1 AND organization_id=$2 AND state IN ('running','reconciling','canceling'))`},
	}
	var pending []SSOOrganizationDeletionPendingReason
	for _, check := range checks {
		if !check.on {
			continue
		}
		var open bool
		if err := tx.QueryRow(ctx, check.sql, tenant, org).Scan(&open); err != nil {
			return nil, 0, err
		}
		if open {
			pending = append(pending, check.reason)
		}
	}
	if !c.TokenVault {
		return pending, ssoOrganizationDeletionGrantsSettled, nil
	}
	var revocable, unsupported, unknown bool
	if err := tx.QueryRow(ctx, ssoOrganizationDeletionGrantsSQL(c.GrantRevocationReceipts, s.keptSQL("v", "$4")), tenant, org, source, s.revocableIn(org)).Scan(&revocable, &unsupported, &unknown); err != nil {
		return nil, 0, err
	}
	if revocable {
		pending = append(pending, SSOOrganizationDeletionPendingRemoteRevocation)
	}
	switch {
	case unknown:
		return pending, ssoOrganizationDeletionGrantsUnknown, nil
	case unsupported:
		return pending, ssoOrganizationDeletionGrantsUnsupported, nil
	}
	return pending, ssoOrganizationDeletionGrantsSettled, nil
}

// revocableIn lists the organization's providers opted into revocation.
func (s *SSOOrganizationDeletion) revocableIn(organization string) []string {
	providers := []string{}
	for key := range s.revocable {
		if key[0] == organization {
			providers = append(providers, key[1])
		}
	}
	return providers
}

// seal records outcome-unknown when a revocation attempt settled without
// acknowledgement, which a rejection or an unsent request also is: the
// receipt names which. Otherwise an erased grant at a provider without
// revocation is an unsupported external operation.
func (s *SSOOrganizationDeletion) seal(scope SSOOrganizationDeletionScope, grants ssoOrganizationDeletionGrantOutcome, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: ssoOrganizationDeletionConsumerID,
		ContractVersion: ssoOrganizationDeletionContractVersion, EventProfile: scope.EventProfile, EventID: scope.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: now.UnixMicro(),
	}
	switch grants {
	case ssoOrganizationDeletionGrantsUnknown:
		spec.Status, spec.LimitationCode = identity.LifecycleAcknowledgementOutcomeUnknown, identity.LifecycleLimitationOutcomeUnknown
	case ssoOrganizationDeletionGrantsUnsupported:
		spec.Status, spec.LimitationCode = identity.LifecycleAcknowledgementLimited, identity.LifecycleLimitationExternalOperationUnsupported
	case ssoOrganizationDeletionGrantsSettled:
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, s.config.RetainedKeys[s.config.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.config.CurrentKeyVersion {
		return identity.LifecycleAcknowledgementV1{}, sso.ErrUnavailable
	}
	return ack, nil
}

// Status returns the original acknowledgement of a settled scope.
// sso.ErrForbidden means none is recorded.
func (s *SSOOrganizationDeletion) Status(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, scope SSOOrganizationDeletionScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if _, ok := ssoOrganizationDeletionSource(ctx, scope); s == nil || q == nil || !ok {
		return zero, sso.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	ack, err := s.read(call, q, scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, storeError(call, err)
	}
	return ack, nil
}

func (s *SSOOrganizationDeletion) read(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, scope SSOOrganizationDeletionScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire []byte
	var occurred time.Time
	var keyVersion int64
	err := q.QueryRow(ctx, `SELECT acknowledgement,occurred_at,key_version FROM `+s.table+`
 WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::text::numeric`,
		string(scope.TenantID), scope.OrganizationID, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&wire, &occurred, &keyVersion)
	if err != nil {
		return zero, err
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 {
		return zero, sso.ErrUnavailable
	}
	key, ok := s.config.RetainedKeys[uint32(keyVersion)]
	if !ok {
		return zero, sso.ErrUnavailable
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != ssoOrganizationDeletionConsumerID ||
		r.ContractVersion != ssoOrganizationDeletionContractVersion || r.EventProfile != scope.EventProfile || r.EventID != scope.EventID || r.EventSchemaMajor != 1 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.OccurredAtMicroseconds != occurred.UnixMicro() ||
		r.EvidenceKeyVersion != uint32(keyVersion) { // #nosec G115 -- keyVersion is bounded above.
		return zero, sso.ErrUnavailable
	}
	return ack, nil
}

// ssoOrganizationDeletionSource validates the scope and returns the cascade's
// 16 raw bytes, the erasure source and retirement command of this deletion.
func ssoOrganizationDeletionSource(ctx context.Context, scope SSOOrganizationDeletionScope) ([]byte, bool) {
	if ctx == nil || scope.TenantID == "" || len(scope.OrganizationID) == 0 || len(scope.OrganizationID) > 128 ||
		scope.Generation == 0 || scope.EventID == "" || (scope.EventProfile != identity.LifecycleEventCanonicalEnvelopeV1 &&
		scope.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1) {
		return nil, false
	}
	if _, err := identity.ParseCascadeID(string(scope.CascadeID)); err != nil {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	// Sealing with a throwaway key checks the event reference against its
	// profile exactly as the real seal will, before anything is erased.
	check, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{1})
	if err != nil {
		return nil, false
	}
	if _, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: ssoOrganizationDeletionConsumerID,
		ContractVersion: ssoOrganizationDeletionContractVersion, EventProfile: scope.EventProfile, EventID: scope.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: 1,
	}, check); err != nil {
		return nil, false
	}
	return raw, true
}

// ssoOrganizationDeletionLoginMarker replaces a retired login's sealed
// binding. It names this deletion and holds no custody; every reader of a
// completed login refuses it definitely.
func ssoOrganizationDeletionLoginMarker(source []byte) []byte {
	return append([]byte(ssoOrganizationDeletionLoginMarkerPrefix), source...)
}

const ssoOrganizationDeletionLoginMarkerPrefix = "sso-organization-deleted-v1:"

// ssoOrganizationDeletionRetiredLogin reports whether wire is the marker of
// a login retired by organization deletion.
func ssoOrganizationDeletionRetiredLogin(wire []byte) bool {
	return len(wire) == len(ssoOrganizationDeletionLoginMarkerPrefix)+16 &&
		string(wire[:len(ssoOrganizationDeletionLoginMarkerPrefix)]) == ssoOrganizationDeletionLoginMarkerPrefix
}
