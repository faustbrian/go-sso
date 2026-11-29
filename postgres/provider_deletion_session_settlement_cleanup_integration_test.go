//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type settlementSessionCleanupPolicy struct {
	tenant identity.TenantID
	user   identity.UserID
}

func (p settlementSessionCleanupPolicy) Decide(ctx context.Context, query authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if query.PolicyRevision == 1 && query.Request.Tenant == authorization.TenantID(p.tenant) &&
		query.Request.Subject.Kind == authorization.SubjectServiceAccount && query.Request.Subject.ID == "settlement-expiry-worker" &&
		query.Request.Action == "identity.session.expire" && query.Request.Resource.Type == "identity.user" &&
		query.Request.Resource.ID == authorization.ResourceID(p.user) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func pruneRevokedSettlementSession(t *testing.T, x *nativeSAMLCallbackFixture, exact session.SessionSpec) {
	t.Helper()
	f, config := x.start.start.enable.f, x.start.start.config
	ctx := f.ctx
	if exact.TenantID != config.TenantID || exact.SessionID == "session-owner" {
		t.Fatal("expiry cleanup requires the exact original provider-issued session")
	}
	// The SAML fixture predates rotation. Install its real digest backfill and
	// deletion-retirement trigger, which CleanupExpired requires, before cleanup.
	installSAMLIDPStorage(t, f, sessionpg.RotationMigrationSource{Schema: config.Session.Schema, Version: 866})
	installSAMLIDPStorage(t, f, sessionpg.CleanupMigrationSource{Schema: config.Session.Schema, Version: 867})
	var linkedRevocation bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM organization_sessions.sessions s
 JOIN organization_sessions.session_issuances i ON i.tenant_id=s.tenant_id AND i.session_id=s.session_id
 JOIN sso_providers.provider_deletion_session_revocation_links l ON l.issuance_command_id=i.command_id
 JOIN organization_sessions.session_revocations r ON r.tenant_id=s.tenant_id AND r.command_id=l.revocation_command_id AND r.session_id=s.session_id
 JOIN sso_providers.providers p ON p.deletion_cascade_id=l.cascade_id AND p.tenant_id=s.tenant_id
 WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=$3 AND s.state='revoked'
 AND i.command_id=$4 AND i.purpose='identity.sso.saml-acs' AND p.provider_id=$5
 AND r.purpose='identity.sso.provider-deletion.session-revoke')`,
		exact.TenantID, exact.UserID, exact.SessionID, x.binary, x.start.profiles[0].ProviderID).Scan(&linkedRevocation); err != nil || !linkedRevocation {
		t.Fatal("native expiry cleanup requires the already-committed original issuance, revocation and atomic link", err)
	}
	readRetained := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.family_id) FROM organization_sessions.families f WHERE f.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'revocations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM organization_sessions.session_revocations r WHERE r.tenant_id=$1),
 'links',(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.cascade_id,l.generation,l.issuance_command_id) FROM sso_providers.provider_deletion_session_revocation_links l),
 'sources',(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.start_command_id) FROM sso_providers.login_transactions l WHERE l.tenant_id=$1),
 'progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.cascade_id,p.generation,p.stream) FROM sso_providers.provider_deletion_session_progress p))`,
			exact.TenantID, exact.SessionID).Scan(&state); err != nil {
			t.Fatal("observe retained original evidence and unrelated live authority before native cleanup", err)
		}
		return state
	}
	retained := readRetained()
	defer clear(retained)
	var databaseNow time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal("sample the native expiry owner's primary clock", err)
	}
	const storedTime = "2006-01-02T15:04:05.000000000Z"
	expiredAt := databaseNow.UTC().Truncate(time.Microsecond).Add(-time.Second).Format(storedTime)
	changed, err := f.pool.Raw().Exec(ctx, `UPDATE organization_sessions.sessions SET expires_at=$1
 WHERE tenant_id=$2 AND user_id=$3 AND session_id=$4 AND state='revoked'`,
		expiredAt, exact.TenantID, exact.UserID, exact.SessionID)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("age only the exact already-revoked live payload's persisted native expiry", err)
	}
	var expired int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM organization_sessions.sessions
 WHERE tenant_id=$1 AND user_id=$2 AND expires_at<=$3`, exact.TenantID, exact.UserID,
		databaseNow.UTC().Truncate(time.Microsecond).Format(storedTime)).Scan(&expired); err != nil || expired != 1 {
		t.Fatal("the native one-row cleanup must have only the exact target as an expired candidate", err)
	}
	policy := settlementSessionCleanupPolicy{tenant: exact.TenantID, user: exact.UserID}
	coordinator := config.Coordinator
	coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	cleanup, err := sessionpg.NewCleanupService(f.pool, sessionpg.CleanupServiceConfig{
		Execution: sessionpg.IssueExecutorConfig{
			Repository: config.Session, Profile: sessionpg.IssueAdmissionConfig(f.profile), Coordinator: coordinator,
			Authorization: policy, Clock: clock.System{}, PolicyID: "settlement-session-expiry", PolicyVersion: 1,
			AuditRetentionVersion: config.AuditRetentionPolicyVersion,
		},
		ActorID: "settlement-expiry-worker", MaximumBatch: 1,
	})
	if err != nil {
		t.Fatal("compose native bounded expiry cleanup on the original fixture primary", err)
	}
	result, err := cleanup.CleanupExpired(ctx, sessionpg.CleanupCommand{
		TenantID: exact.TenantID, UserID: exact.UserID, CommandID: commandID(t),
		CorrelationID: "settlement-revoked-payload-expiry", Limit: 1,
	})
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted ||
		result.Deleted != 1 || result.RemainingLag != 0 || result.ObservedAt.Before(databaseNow) {
		t.Fatal("native expiry cleanup must commit exactly one bounded payload deletion", err)
	}
	var removed, digestRetired bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM organization_sessions.sessions WHERE tenant_id=$1 AND session_id=$2),
 EXISTS(SELECT 1 FROM organization_sessions.token_claims WHERE tenant_id=$1 AND session_id=$2
 AND digest_version=$3 AND digest=$4 AND retired)`,
		exact.TenantID, exact.SessionID, int64(exact.Lookup.KeyVersion), exact.Lookup.Sum[:]).Scan(&removed, &digestRetired); err != nil || !removed || !digestRetired {
		t.Fatal("the native cleaner must remove the live payload and terminally retire its real digest", err)
	}
	after := readRetained()
	defer clear(after)
	if !bytes.Equal(retained, after) {
		t.Fatal("live-payload expiry changed a sibling, native issuance, revocation journal, atomic link or source checkpoint")
	}
}
