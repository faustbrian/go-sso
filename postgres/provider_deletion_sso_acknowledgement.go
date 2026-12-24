package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

var providerDeletionSSOAckTarget = providerDeletionErasureTarget{
	profile: "sso/provider-deletion-sso-acknowledgement/v1", contract: "sso.provider-deletion-sso-acknowledgement",
	operation: "identity.sso.provider-deletion.acknowledge-sso", schema: "sso-provider-deletion-sso-acknowledgement-v1",
	subject: "sso_provider_deletion_consumer", event: "sso.provider_deletion_consumer.applied.v1"}

// Drain limitation codes name what still blocks the sso acknowledgement.
const (
	ssoDrainLoginTransaction = "login-transaction"
	ssoDrainLogoutInFlight   = "logout-in-flight"
	ssoDrainIDPConfirmation  = "saml-idp-confirmation"
	ssoDrainLogoutRequest    = "saml-logout-request"
	ssoDrainLogoutSubject    = "saml-logout-subject"
	ssoDrainTokenCustody     = "token-custody"
	// ssoDrainGrantInFlight is informational: it counts only fences whose
	// grant still holds a token, so token-custody is always reported with
	// it and alone keeps the consumer pending. It names the refresh or
	// revocation still in flight on that token.
	ssoDrainGrantInFlight = "grant-in-flight"
	ssoDrainCredential    = "credential"
	ssoDrainDirectorySync = "directory-sync"
)

// ProviderDeletionSSOAcknowledgement reports the sso deletion consumer of an
// enabled provider. Pending lists what remains and records nothing; it is
// never a partial acknowledgement. A fresh acknowledgement carries the
// committed native command in Completion and its signed applied proof; an
// already recorded one is returned verified, with an empty Completion,
// even under a later hold.
type ProviderDeletionSSOAcknowledgement struct {
	Held            bool
	Pending         []string
	Completion      identity.CommandResult
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ssoDrainTables are the optional custody tables a host may not install; an
// absent table holds nothing to drain.
var ssoDrainTables = []string{
	"sso_providers.saml_idp_confirmations", "sso_providers.saml_logout_requests", "sso_providers.saml_logout_subjects",
	"sso_providers.provider_login_token_sets", "sso_providers.provider_grant_fences",
	"sso_providers.provider_grant_refresh_receipts", "sso_providers.provider_grant_revocation_receipts",
	"sso_providers.directory_sync_generations",
}

// ssoDrainQueryer reads exactly one row, from the pool or from borrowed
// Work, which has no QueryRow.
type ssoDrainQueryer interface {
	scanRow(ctx context.Context, sql string, args []any, dest ...any) error
}

type poolRows struct {
	q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
}

func (r poolRows) scanRow(ctx context.Context, sql string, args []any, dest ...any) error {
	return r.q.QueryRow(ctx, sql, args...).Scan(dest...)
}

type workRows struct{ w kernel.Work }

func (r workRows) scanRow(ctx context.Context, sql string, args []any, dest ...any) error {
	rows, err := r.w.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := rows.Scan(dest...); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

// ssoDrainLimitations returns every remaining sso custody item of the
// deleted provider, in a fixed order. $1..$5 are tenant, organization,
// provider, cascade and generation. Logout transactions carry no provider
// binding, so they are bounded by their 10-minute expiry from the cascade's
// requested_at: a logout start needs the provider enabled, and deletion
// disabled it then. Both sides use the database clock.
func ssoDrainLimitations(ctx context.Context, q ssoDrainQueryer, args []any) ([]string, error) {
	installed := map[string]bool{}
	for _, table := range ssoDrainTables {
		var present bool
		if err := q.scanRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, []any{table}, &present); err != nil {
			return nil, err
		}
		installed[table] = present
	}
	// A retired row no longer holds custody. The retirement columns arrive
	// with their own optional migrations; without one, nothing was retired.
	retirable := map[string]bool{}
	for _, table := range []string{"saml_idp_confirmations", "saml_logout_requests", "saml_logout_subjects"} {
		if !installed["sso_providers."+table] {
			continue
		}
		var present bool
		if err := q.scanRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass($1) AND attname='retired_at' AND NOT attisdropped)`, []any{"sso_providers." + table}, &present); err != nil {
			return nil, err
		}
		retirable[table] = present
	}
	unretired := func(table string) string {
		if retirable[table] {
			return ` AND retired_at IS NULL`
		}
		return ``
	}
	type item struct{ code, sql string }
	scope := `tenant_id=$1 AND organization_id=$2 AND provider_id=$3`
	items := []item{
		{ssoDrainLoginTransaction, `EXISTS(SELECT 1 FROM sso_providers.login_transactions WHERE ` + scope + ` AND completed_at IS NULL)`},
		{ssoDrainLogoutInFlight, `pg_catalog.clock_timestamp() < (SELECT requested_at FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$4 AND generation=$5::numeric) + interval '10 minutes'`},
	}
	if installed["sso_providers.saml_idp_confirmations"] {
		items = append(items, item{ssoDrainIDPConfirmation, `EXISTS(SELECT 1 FROM sso_providers.saml_idp_confirmations WHERE ` + scope + ` AND completed_at IS NULL` + unretired("saml_idp_confirmations") + `)`})
	}
	if installed["sso_providers.saml_logout_requests"] {
		items = append(items, item{ssoDrainLogoutRequest, `EXISTS(SELECT 1 FROM sso_providers.saml_logout_requests WHERE ` + scope + unretired("saml_logout_requests") + `)`})
	}
	if installed["sso_providers.saml_logout_subjects"] {
		items = append(items, item{ssoDrainLogoutSubject, `EXISTS(SELECT 1 FROM sso_providers.saml_logout_subjects WHERE ` + scope + unretired("saml_logout_subjects") + `)`})
	}
	if installed["sso_providers.provider_login_token_sets"] {
		items = append(items, item{ssoDrainTokenCustody, `EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets WHERE ` + scope + ` AND token_ciphertext IS NOT NULL)`})
		if installed["sso_providers.provider_grant_fences"] {
			settled := []string{}
			for _, receipts := range []string{"sso_providers.provider_grant_refresh_receipts", "sso_providers.provider_grant_revocation_receipts"} {
				if installed[receipts] {
					settled = append(settled, `EXISTS(SELECT 1 FROM `+receipts+` r WHERE r.tenant_id=f.tenant_id AND r.attempt_command_id=f.attempt_command_id)`)
				}
			}
			unsettled := `true`
			if len(settled) > 0 {
				unsettled = `NOT (` + strings.Join(settled, ` OR `) + `)`
			}
			items = append(items, item{ssoDrainGrantInFlight, `EXISTS(SELECT 1 FROM sso_providers.provider_grant_fences f JOIN sso_providers.provider_login_token_sets v
 ON v.tenant_id=f.tenant_id AND v.origin_command_id=f.grant_command_id
 WHERE v.tenant_id=$1 AND v.organization_id=$2 AND v.provider_id=$3 AND v.token_ciphertext IS NOT NULL AND ` + unsettled + `)`})
		}
	}
	items = append(items, item{ssoDrainCredential, `EXISTS(SELECT 1 FROM sso_providers.credentials WHERE ` + scope + `)`})
	if installed["sso_providers.directory_sync_generations"] {
		items = append(items, item{ssoDrainDirectorySync, `EXISTS(SELECT 1 FROM sso_providers.directory_sync_generations WHERE ` + scope + ` AND state IN ('running','reconciling','canceling'))`})
	}
	columns := make([]string, 0, len(items))
	for _, it := range items {
		columns = append(columns, `COALESCE(`+it.sql+`,true)`)
	}
	flags := make([]bool, len(items))
	targets := make([]any, len(items))
	for i := range flags {
		targets[i] = &flags[i]
	}
	if err := q.scanRow(ctx, `SELECT `+strings.Join(columns, ","), args, targets...); err != nil {
		return nil, err
	}
	var remaining []string
	for i, it := range items {
		if flags[i] {
			remaining = append(remaining, it.code)
		}
	}
	return remaining, nil
}

// ApplyProviderDeletionSSOAcknowledgement closes the sso consumer of an
// enabled provider's deletion. It requires current provider-delete
// authority, the SSO acknowledgement keys
// (WithProviderDeletionSSOOIDCAcknowledgement) and the committed credential
// erasure command of this provider. While any sso custody remains it
// returns Pending with the remaining item codes and records nothing. When
// none remains, one native audited command re-runs the same proof under the
// provider, cascade and consumer locks and, in that transaction, signs the
// applied acknowledgement and moves the consumer row from pending to applied;
// a race that brings an item back makes the command NotCommitted, and Failed
// retries it. The never-enabled OIDC profile keeps its own acknowledgement.
func (s *ProviderService) ApplyProviderDeletionSSOAcknowledgement(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, credentialErasure, failed identity.CommandID) (ProviderDeletionSSOAcknowledgement, error) {
	var zero ProviderDeletionSSOAcknowledgement
	if s == nil || s.deletionSSOOIDCAck == nil {
		return zero, sso.ErrForbidden
	}
	if _, err := identity.ParseCommandID(string(credentialErasure)); err != nil || credentialErasure == failed {
		return zero, sso.ErrInvalidInput
	}
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return zero, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	if err != nil || len(raw) != 16 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	p := &providerTokenErasurePhase{service: s, target: providerDeletionSSOAckTarget, admission: admission, raw: raw, failed: failed, credentialErasure: credentialErasure,
		scope: sessionScopeFor(s, provider, parsed, generation)}
	var held, neverEnabledOIDC bool
	err = s.pool.Raw().QueryRow(ctx, lockDeletedProviderTokenScopeSQL, p.args()...).Scan(&held, &neverEnabledOIDC)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && neverEnabledOIDC {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, storeError(ctx, err)
	}
	// A recorded acknowledgement takes precedence over a later hold and is
	// returned as recorded, after its proof verifies, without a new command.
	if ack, err := p.recordedSSOAcknowledgement(ctx); err == nil {
		if _, err := s.admitDelete(ctx); err != nil {
			return zero, err
		}
		return ProviderDeletionSSOAcknowledgement{Acknowledgement: ack}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return zero, err
	}
	if held {
		return ProviderDeletionSSOAcknowledgement{Held: true}, nil
	}
	remaining, err := ssoDrainLimitations(ctx, poolRows{s.pool.Raw()}, p.args())
	if err != nil {
		return zero, storeError(ctx, err)
	}
	if len(remaining) > 0 {
		return ProviderDeletionSSOAcknowledgement{Pending: remaining}, nil
	}
	result, err := p.execute(ctx)
	if err != nil {
		return ProviderDeletionSSOAcknowledgement{Completion: result}, err
	}
	ack, err := p.readSSOAcknowledgement(ctx, poolRows{s.pool.Raw()})
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return ProviderDeletionSSOAcknowledgement{Completion: result, Acknowledgement: ack}, nil
}

const lockProviderDeletionSSOConsumerSQL = `SELECT c.trigger_event_id,u.state,u.applied_command_id,u.applied_at,u.sso_ack_key_version,u.sso_acknowledgement,u.sso_ack_retirement_command_id
 FROM sso_providers.provider_deletion_cascades c
 JOIN sso_providers.provider_deletion_consumers u ON u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='sso'
 WHERE c.cascade_id=$1 AND c.generation=$2::numeric AND u.contract_version=$3 AND u.contract_fingerprint=$4`

// The credential erasure must be a committed erase-credential command whose
// audit names this provider.
const providerDeletionSSOCredentialErasureSQL = `SELECT EXISTS(SELECT 1 FROM identity.commands j
 JOIN audit.identity_command_bindings b ON b.command_id=j.command_id
 JOIN audit.records r ON r.record_id=b.event_id
 WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='identity.sso.provider-deletion.erase-credential' AND j.state='committed'
 AND r.tenant_id=$2 AND r.subject_id=$3 AND r.action='identity.sso.provider-deletion.erase-credential' AND r.outcome=1)`

func (p *providerTokenErasurePhase) consumerArgs() []any {
	contract := p.service.deletion.ConsumerContracts[providerDeletionSSOConsumerID]
	return []any{p.raw, strconv.FormatUint(p.scope.Generation, 10), int64(contract.Version), contract.Fingerprint[:]}
}

func (p *providerTokenErasurePhase) ssoAcknowledgementSpec(event string, at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
		ConsumerID: providerDeletionSSOConsumerID, ContractVersion: p.service.deletion.ConsumerContracts[providerDeletionSSOConsumerID].Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: event, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}

// readSSOAcknowledgement returns the verified applied acknowledgement, or
// pgx.ErrNoRows while the consumer is still pending.
func (p *providerTokenErasurePhase) readSSOAcknowledgement(ctx context.Context, q ssoDrainQueryer) (identity.LifecycleAcknowledgementV1, error) {
	var stored storedProviderDeletionSCIMConsumer
	var retirement []byte
	if err := q.scanRow(ctx, lockProviderDeletionSSOConsumerSQL, p.consumerArgs(), &stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire, &retirement); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer clear(stored.wire)
	if stored.state == "pending" {
		return identity.LifecycleAcknowledgementV1{}, pgx.ErrNoRows
	}
	erasure, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.credentialErasure))
	if stored.at == nil || string(retirement) != string(erasure) {
		return identity.LifecycleAcknowledgementV1{}, sso.ErrConflict
	}
	return verifySignedProviderDeletionConsumerProof(stored, p.ssoAcknowledgementSpec(stored.event, *stored.at),
		identity.CommandID(base64.RawURLEncoding.EncodeToString(stored.command)), p.service.deletionSSOOIDCAck.Keys)
}

// checkSSOAcknowledgementScope locks the pending sso consumer row and
// requires the credential erasure, under the command's Work.
func (p *providerTokenErasurePhase) checkSSOAcknowledgementScope(ctx context.Context, w kernel.Work) (string, error) {
	rows, err := w.Query(ctx, lockProviderDeletionSSOConsumerSQL+` FOR UPDATE OF u FOR SHARE OF c`, p.consumerArgs()...)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", identity.ForbiddenError{}
	}
	var stored storedProviderDeletionSCIMConsumer
	var retirement []byte
	if err := rows.Scan(&stored.event, &stored.state, &stored.command, &stored.at, &stored.keyVersion, &stored.wire, &retirement); err != nil || rows.Next() || rows.Err() != nil {
		return "", identity.UnavailableError{}
	}
	clear(stored.wire)
	rows.Close()
	if stored.state != "pending" {
		return "", identity.ConflictError{}
	}
	if err := requireProviderDeletionConsumerGuard(ctx, w, providerDeletionSSOOIDCAcknowledgementGuardSQL); err != nil {
		return "", err
	}
	erasure, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.credentialErasure))
	var erased bool
	if err := (workRows{w}).scanRow(ctx, providerDeletionSSOCredentialErasureSQL, []any{erasure, string(p.binding.TenantID), p.scope.ProviderID}, &erased); err != nil {
		return "", err
	}
	if !erased {
		return "", identity.ForbiddenError{}
	}
	return stored.event, nil
}

// applySSOAcknowledgement re-runs the drain proof under the locks held by
// CheckFeatureCommit and, only when nothing remains, signs and records the
// applied acknowledgement in the same Work.
func (p *providerTokenErasurePhase) applySSOAcknowledgement(ctx context.Context, w kernel.Work) error {
	event, err := p.checkSSOAcknowledgementScope(ctx, w)
	if err != nil {
		return err
	}
	remaining, err := ssoDrainLimitations(ctx, workRows{w}, p.args())
	if err != nil {
		return err
	}
	if len(remaining) > 0 {
		return identity.ForbiddenError{}
	}
	keys := p.service.deletionSSOOIDCAck
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(p.ssoAcknowledgementSpec(event, now), keys.Keys[keys.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != keys.CurrentKeyVersion {
		return identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	contract := p.service.deletion.ConsumerContracts[providerDeletionSSOConsumerID]
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	erasure, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.credentialErasure))
	n, err := w.Exec(ctx, updateProviderDeletionSSOOIDCAcknowledgementSQL, p.raw, strconv.FormatUint(p.scope.Generation, 10),
		int64(contract.Version), contract.Fingerprint[:], command, now, int64(keys.CurrentKeyVersion), wire, erasure)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// recordedSSOAcknowledgement returns the verified recorded acknowledgement,
// or pgx.ErrNoRows while the consumer is pending.
func (p *providerTokenErasurePhase) recordedSSOAcknowledgement(ctx context.Context) (identity.LifecycleAcknowledgementV1, error) {
	return p.readSSOAcknowledgement(ctx, poolRows{p.service.pool.Raw()})
}
