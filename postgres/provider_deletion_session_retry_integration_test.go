//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

type providerDeletionSessionRetrier interface {
	RetryProviderDeletionSession(context.Context, sso.ProviderID, organization.CascadeID, uint64, identity.CommandID, identity.CommandID) (identity.CommandResult, error)
}

func TestNativeProviderDeletionSessionRetryAfterProvenLateRollback(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f, ctx := x.start.enable.f, x.start.enable.f.ctx
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the original real OIDC session before deletion", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.Authentication.Proof.Method != "sso-oidc" || exact.SessionID == "session-owner" {
		t.Fatal("retain genuine native OIDC issuance distinct from the operator session", err)
	}
	other, err := x.completion.SigninCallback(ctx, x.newAttempt(t, "native-provider-deletion-session-retry-other-code", nil, time.Time{}))
	if err != nil || other.Completion.Outcome != identity.CommitOutcomeCommitted || other.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 2 {
		t.Fatal("commit another real session from the same provider as a valid-scope substitution control", err)
	}
	sibling, err := other.Issuance.Session.Bindings()
	if err != nil || sibling.SessionID == exact.SessionID || sibling.UserID != exact.UserID {
		t.Fatal("retain a distinct same-provider issuance under the original user", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "organization_sessions", Version: 826, ValidationVersion: 827, PreviousConstraint: "session_revocations_purpose_check",
	})
	profile := x.start.config.Profiles[0]
	admin := nativeProviderDeletionService(t, x.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit the exact provider deletion generation before local session work", err)
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	readTarget := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s) FROM organization_sessions.sessions s WHERE tenant_id=$1 AND session_id=$2`,
			exact.TenantID, exact.SessionID).Scan(&state); err != nil {
			t.Fatal("read the real target before and after the provisional revocation", err)
		}
		return state
	}
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.session_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$3),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$4),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$4))`,
			exact.TenantID, exact.SessionID, profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("read real sibling sessions and the exact pending provider deletion", err)
		}
		return state
	}
	originalTarget, preserved := readTarget(), readPreserved()
	defer clear(originalTarget)
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		after := readPreserved()
		defer clear(after)
		if !bytes.Equal(preserved, after) || x.posts.Load() != 2 {
			t.Fatal("session retry changed another session, family, original issuance or deletion consumer, or contacted the provider")
		}
		var pending bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND EXISTS(SELECT 1 FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.consumer_id='identity/session' AND u.state='pending')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 AND EXISTS(SELECT 1 FROM organization_sessions.sessions WHERE tenant_id=$1 AND session_id='session-owner' AND state='active')
 FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$2 AND c.generation=1`, exact.TenantID, rawCascade).Scan(&pending); err != nil || !pending {
			t.Fatal("retry must leave session consumer acknowledgement pending and preserve operator access", err)
		}
	}
	// Like the provider-admission rollback fixture, this sequence survives the
	// transaction and proves the real session update and journal reached outbox.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE SEQUENCE sso_providers.session_revocation_outbox_failure_attempts;
 CREATE FUNCTION sso_providers.reject_session_revocation_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.topic='session.revoked.v1' THEN
   IF NOT EXISTS(SELECT 1 FROM organization_sessions.sessions s
     JOIN organization_sessions.session_revocations r USING(tenant_id,session_id,user_id)
     WHERE s.state='revoked' AND r.purpose='identity.sso.provider-deletion.session-revoke'
     AND r.before_version=s.version AND r.after_version=s.version+1) THEN
    RAISE EXCEPTION 'fixture did not reach provisional session revocation and journal';
   END IF;
   PERFORM nextval('sso_providers.session_revocation_outbox_failure_attempts');
   RAISE EXCEPTION 'controlled session revocation outbox rollback';
  END IF;
  RETURN NEW;
 END $$;
 CREATE TRIGGER reject_session_revocation_outbox BEFORE INSERT ON outbox_messages
 FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_session_revocation_outbox()`); err != nil {
		t.Fatal("install isolated late session outbox failure", err)
	}
	failed, err := admin.ApplyProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
	if err == nil || failed.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("controlled outbox rollback exposed a committed revocation", err)
	}
	var reached bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT is_called FROM sso_providers.session_revocation_outbox_failure_attempts`).Scan(&reached); err != nil || !reached {
		t.Fatal("the actual session update and revocation journal did not reach the failing outbox boundary", err)
	}
	assertRolledBack := func() {
		t.Helper()
		after := readTarget()
		defer clear(after)
		var journal, audits, events int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.session_revocations WHERE tenant_id=$1),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-revoke' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='session.revoked.v1')`, exact.TenantID).Scan(&journal, &audits, &events)
		if err != nil || !bytes.Equal(originalTarget, after) || journal != 0 || audits != 0 || events != 0 {
			t.Fatal("late rollback retained a target mutation, native revocation journal, success audit or event", err)
		}
		assertPreserved()
	}
	assertRolledBack()
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE outbox_messages DISABLE TRIGGER reject_session_revocation_outbox`); err != nil {
		t.Fatal("disable only the isolated fixture fault", err)
	}
	notCommitted, err := admin.ApplyProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
	var prior identity.NotCommittedError
	terminal := errors.As(err, &prior) && prior.CommandID != ""
	if !terminal && notCommitted.Validate() == nil && notCommitted.Outcome == identity.CommitOutcomeNotCommitted && notCommitted.Binding.CommandID != "" {
		prior.CommandID, terminal = notCommitted.Binding.CommandID, true
	}
	if !terminal || notCommitted.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("exact original request must distinguish authoritative terminal rollback from an unknown result", err)
	}
	assertRolledBack()
	retrier, ok := any(admin).(providerDeletionSessionRetrier)
	if !ok {
		t.Fatal("proven terminal rollback has no exact native provider-deletion session retry operation")
	}
	for _, invalid := range []struct {
		issuance identity.CommandID
		failed   identity.CommandID
	}{
		{other.Completion.Binding.CommandID, prior.CommandID},
		{issued.Completion.Binding.CommandID, other.Completion.Binding.CommandID},
		{issued.Completion.Binding.CommandID, commandID(t)},
	} {
		if result, err := retrier.RetryProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, invalid.issuance, invalid.failed); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("a different valid-scope issuance, committed command or absent command anchored retry", err)
		}
		assertRolledBack()
	}
	var original identity.CommandResult
	for attempt := range 2 {
		result, err := retrier.RetryProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID, prior.CommandID)
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
			result.Binding.CommandID == prior.CommandID || result.Binding.RecordID != exact.SessionID ||
			result.Feature.BeforeVersion != exact.Version || result.Feature.AfterVersion != exact.Version+1 {
			t.Fatal("exact terminal anchor did not commit and recover one distinct successor", err)
		}
		if attempt == 0 {
			original = result
		} else if !reflect.DeepEqual(result, original) {
			t.Fatal("repeated terminal anchor replaced its original successor receipt")
		}
		rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Binding.CommandID))
		if err != nil {
			t.Fatal(err)
		}
		var revoked bool
		var journal, audits, events int
		err = f.pool.Raw().QueryRow(ctx, `SELECT s.state='revoked',
 (SELECT count(*) FROM organization_sessions.session_revocations r WHERE r.tenant_id=s.tenant_id AND r.session_id=s.session_id AND r.command_id=$3 AND r.purpose='identity.sso.provider-deletion.session-revoke' AND r.before_version=$4::numeric AND r.after_version=$4::numeric+1),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-revoke' AND subject_id=$2 AND outcome=1),
 (SELECT count(*) FROM identity_outbox_bindings b JOIN outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$3 AND m.topic='session.revoked.v1')
 FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id=$2`, exact.TenantID, exact.SessionID, rawCommand, strconv.FormatUint(exact.Version, 10)).Scan(&revoked, &journal, &audits, &events)
		clear(rawCommand)
		if err != nil || !revoked || journal != 1 || audits != 1 || events != 1 {
			t.Fatal("retry omitted or duplicated its durable successor revocation, audit or bound event", err)
		}
		assertPreserved()
	}
	if result, err := retrier.RetryProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, issued.Completion.Binding.CommandID, original.Binding.CommandID); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("committed revocation successor was accepted as a failed retry anchor", err)
	}
	assertPreserved()
}
