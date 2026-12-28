package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

const ssoAnonymizationConsumerID = "sso"

// ErrSSOAnonymizationOutcomeUnknown means the primary did not acknowledge the
// erasure and checkpoint commit. Query Status or retry the exact scope.
var ErrSSOAnonymizationOutcomeUnknown = errors.New("sso/postgres: anonymization completion outcome unknown")

// ErrSSOAnonymizationPending means this consumer has stored no acknowledgement
// for the scope yet. ReadUserAnonymizeSSOCompletion wraps it with the
// kernel's ErrUserAnonymizeCompletionPending.
var ErrSSOAnonymizationPending = errors.New("sso/postgres: anonymization completion pending")

// SSOAnonymizationState describes the "sso" consumer only.
type SSOAnonymizationState string

const (
	// SSOAnonymizationApplied carries the committed applied acknowledgement.
	SSOAnonymizationApplied SSOAnonymizationState = "applied"
	// SSOAnonymizationNotApplicable carries a host's not_applicable
	// acknowledgement: it composes no SSO token custody.
	SSOAnonymizationNotApplicable SSOAnonymizationState = "not-applicable"
	// SSOAnonymizationHeld leaves the generation pending under a legal hold.
	SSOAnonymizationHeld SSOAnonymizationState = "retained-under-hold"
)

// SSOAnonymizationResult is not authority to terminalize a user.
type SSOAnonymizationResult struct {
	State           SSOAnonymizationState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// SSOAnonymizationConfig is trusted composition input. Schema holds the
// acknowledgement table from UserAnonymizeSSOAcknowledgementMigrationSource.
// RetainedKeys are this consumer's own evidence keys; keep earlier versions
// while their acknowledgements are readable.
type SSOAnonymizationConfig struct {
	Schema                 string
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	MaximumDuration        time.Duration
}

func (SSOAnonymizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.SSOAnonymizationConfig(redacted)"))
}
func (SSOAnonymizationConfig) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.SSOAnonymizationConfig(redacted)")
}
func (SSOAnonymizationConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (SSOAnonymizationConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// SSOAnonymization is the "sso" consumer of user anonymization. The applied
// variant crypto-erases every retained enterprise token set of the user, OIDC
// and OAuth 2.0, keeping each row's linkage, and records the signed applied
// acknowledgement in the same transaction. The not-applicable variant is for
// a host that composes no SSO token custody: it records a signed
// not_applicable acknowledgement and reads no provider schema. Both start no
// background work and serialize on the kernel's original user lock.
type SSOAnonymization struct {
	pool              *database.Pool
	table             string
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	maximumDuration   time.Duration
	applicable        bool
}

// NewSSOAnonymization selects the applied consumer. Install the token vault,
// local-disposition and ProviderTokenErasureMigrationSource histories and the
// acknowledgement table first.
func NewSSOAnonymization(pool *database.Pool, config SSOAnonymizationConfig) (*SSOAnonymization, error) {
	return newSSOAnonymization(pool, config, true)
}

// NewSSOAnonymizationNotApplicable selects the not_applicable consumer for a
// host without SSO. Only the acknowledgement table is required. It refuses
// with sso.ErrConflict when the host stores SSO token custody and the user
// still has a retained token set.
func NewSSOAnonymizationNotApplicable(pool *database.Pool, config SSOAnonymizationConfig) (*SSOAnonymization, error) {
	return newSSOAnonymization(pool, config, false)
}

func newSSOAnonymization(pool *database.Pool, config SSOAnonymizationConfig, applicable bool) (*SSOAnonymization, error) {
	if pool == nil || !ssoAcknowledgementSchemaPattern.MatchString(config.Schema) || config.ConsumerContract.Version == 0 ||
		config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 || config.CurrentKeyVersion == 0 ||
		len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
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
	return &SSOAnonymization{pool: pool, table: pgx.Identifier{config.Schema, "sso_user_anonymize_acknowledgements"}.Sanitize(),
		selection:         kernel.UserAnonymizeConsumerSelection{ID: ssoAnonymizationConsumerID, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, maximumDuration: config.MaximumDuration, applicable: applicable}, nil
}

// Format redacts the evidence keys.
func (*SSOAnonymization) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.SSOAnonymization(redacted)"))
}
func (*SSOAnonymization) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (*SSOAnonymization) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }

// Complete records the first and only "sso" acknowledgement for an exact
// admitted generation. The applied variant erases the user's retained token
// sets in the same transaction; a hold leaves the scope pending and erases
// nothing. A repeat returns the original acknowledgement, even when a hold
// was placed after it was recorded.
func (s *SSOAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (SSOAnonymizationResult, error) {
	var zero SSOAnonymizationResult
	source, ok := ssoAnonymizationSource(ctx, scope)
	if s == nil || s.pool == nil || !ok {
		return zero, sso.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, storeError(call, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- the bounded rollback must release the admission locks even after the caller cancels
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return zero, providerError(call, err)
	}
	// A recorded acknowledgement takes precedence over a later hold: the
	// erasure already committed, so a repeat returns the original record.
	if prior, err := s.read(call, tx, scope); err == nil {
		return s.result(prior), nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return zero, err
	}
	if admission.Held {
		return SSOAnonymizationResult{State: SSOAnonymizationHeld}, call.Err()
	}
	if !s.applicable {
		retained, err := ssoTokenCustodyRetained(call, tx, scope)
		if err != nil {
			return zero, err
		}
		if retained {
			// A host that keeps SSO token custody for this user must erase it.
			return zero, sso.ErrConflict
		}
	}
	if s.applicable {
		if _, err := eraseProviderTokenSets(call, func(ctx context.Context, sql string, args ...any) (int64, error) {
			tag, err := tx.Exec(ctx, sql, args...)
			return tag.RowsAffected(), err
		}, providerTokenErasureUserAnonymized, source, providerTokenErasureScope{tenant: scope.TenantID, user: scope.UserID}); err != nil {
			return zero, storeError(call, err)
		}
	}
	var now time.Time
	if err := tx.QueryRow(call, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, storeError(call, err)
	}
	ack, err := s.seal(scope, admission, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return zero, err
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	tag, err := tx.Exec(call, `INSERT INTO `+s.table+` (tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		time.UnixMicro(ack.Record().OccurredAtMicroseconds).UTC(), int64(s.currentKeyVersion), wire)
	if err != nil {
		return zero, storeError(call, err)
	}
	if call.Err() != nil {
		return zero, call.Err()
	}
	if tag.RowsAffected() != 1 {
		return zero, sso.ErrUnavailable
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSSOAnonymizationOutcomeUnknown
	}
	return s.result(ack), nil
}

// Status returns the authenticated original acknowledgement for the scope.
// sso.ErrForbidden means none is recorded; it does not imply erasure.
func (s *SSOAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (SSOAnonymizationResult, error) {
	if _, ok := ssoAnonymizationSource(ctx, scope); s == nil || s.pool == nil || !ok {
		return SSOAnonymizationResult{}, sso.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	ack, err := s.read(call, s.pool.Raw(), scope)
	if err != nil {
		return SSOAnonymizationResult{}, storeError(call, err)
	}
	return s.result(ack), nil
}

func (s *SSOAnonymization) result(ack identity.LifecycleAcknowledgementV1) SSOAnonymizationResult {
	if ack.Record().Status == identity.LifecycleAcknowledgementNotApplicable {
		return SSOAnonymizationResult{State: SSOAnonymizationNotApplicable, Acknowledgement: ack}
	}
	return SSOAnonymizationResult{State: SSOAnonymizationApplied, Acknowledgement: ack}
}

// ssoAnonymizationSource validates the scope and returns the cascade's
// 16-byte identity, recorded as each erasure's source.
func ssoAnonymizationSource(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) ([]byte, bool) {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	if ctx == nil || scope.Generation == 0 || user.Validate(scope.TenantID) != nil {
		return nil, false
	}
	if _, err := identity.ParseCascadeID(string(scope.CascadeID)); err != nil {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	return raw, err == nil && len(raw) == 16
}

func (s *SSOAnonymization) status() identity.LifecycleAcknowledgementStatus {
	if s.applicable {
		return identity.LifecycleAcknowledgementApplied
	}
	return identity.LifecycleAcknowledgementNotApplicable
}

func (s *SSOAnonymization) seal(scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, now time.Time) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if admission.Held || admission.EventSchemaVersion != 1 || now.IsZero() {
		return zero, sso.ErrUnavailable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: ssoAnonymizationConsumerID,
		ContractVersion: s.selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: s.status(), OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion {
		return zero, sso.ErrUnavailable
	}
	return ack, nil
}

type ssoAnonymizationRow interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *SSOAnonymization) read(ctx context.Context, reader ssoAnonymizationRow, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM `+s.table+` a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='sso'`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).
		Scan(&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if err != nil {
		return zero, err
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, s.selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() {
		return zero, sso.ErrUnavailable
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, s.keys[uint32(keyVersion)])
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != ssoAnonymizationConsumerID ||
		r.ContractVersion != s.selection.Contract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		r.Status != s.status() || r.LimitationCode != "" || r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() { // #nosec G115 -- keyVersion is bounded above.
		return zero, sso.ErrUnavailable
	}
	return ack, nil
}

// ssoTokenCustodyRetained reports whether this host stores SSO token custody
// and the user still has a retained token set. The not_applicable consumer
// refuses then, so a host with SSO cannot skip erasure. A host without the
// token vault table has nothing to erase.
func ssoTokenCustodyRetained(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	// to_regclass hides a table in a schema the role cannot use, so an
	// existing but unreadable sso_providers schema fails closed rather than
	// reading as a host without SSO.
	var schema, usable bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='sso_providers'),
 COALESCE(pg_catalog.has_schema_privilege((SELECT oid FROM pg_catalog.pg_namespace WHERE nspname='sso_providers'),'USAGE'),false)`).Scan(&schema, &usable); err != nil {
		return false, storeError(ctx, err)
	}
	if !schema {
		return false, nil
	}
	if !usable {
		return false, sso.ErrConflict
	}
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('sso_providers.provider_login_token_sets') IS NOT NULL`).Scan(&installed); err != nil {
		return false, storeError(ctx, err)
	}
	if !installed {
		return false, nil
	}
	var retained bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets
 WHERE tenant_id=$1 AND user_id=$2 AND token_ciphertext IS NOT NULL)`, string(scope.TenantID), string(scope.UserID)).Scan(&retained)
	if err != nil {
		return false, storeError(ctx, err)
	}
	return retained, nil
}

// SSOAnonymization is the kernel application's sso completion source.
var _ kernel.UserAnonymizeSSOCompletionSource = (*SSOAnonymization)(nil)

// ReadUserAnonymizeSSOCompletion implements the kernel's
// UserAnonymizeSSOCompletionSource: inside the caller's transaction it
// returns the authenticated acknowledgement this consumer already stored for
// the exact scope and frozen contract. It does not sign, erase or commit.
// When none is stored yet it returns an error matching both the kernel's
// ErrUserAnonymizeCompletionPending and ErrSSOAnonymizationPending; every
// other error is returned as is.
func (s *SSOAnonymization) ReadUserAnonymizeSSOCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if _, ok := ssoAnonymizationSource(ctx, scope); s == nil || s.pool == nil || tx == nil || !ok {
		return identity.LifecycleAcknowledgementV1{}, sso.ErrInvalidInput
	}
	ack, err := s.read(ctx, tx, scope)
	return ack, userAnonymizeCompletionPending(err)
}

// userAnonymizeCompletionPending maps "nothing stored yet" to the kernel's
// retryable pending class, keeping the sso sentinel in the chain; nil and
// every other error pass through unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, ErrSSOAnonymizationPending)
	}
	return err
}
