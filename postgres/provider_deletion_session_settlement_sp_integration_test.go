//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerDeletionSessionBatchSettler interface {
	SettleProviderDeletionSessionBatch(context.Context, sso.ProviderID, organization.CascadeID, uint64, ssopg.ProviderDeletionSessionSettlementQuery) (ssopg.ProviderDeletionSessionSettlementResult, error)
}

type providerDeletionSessionSettlementEnabler interface {
	WithProviderDeletionSessionSettlement() (*ssopg.ProviderService, error)
}

func TestNativeProviderDeletionSessionSettlementSPResumesOnlySettledSources(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f, profile := x.start.start.enable.f, x.start.profiles[0]
	ctx, tenant := f.ctx, x.start.start.config.TenantID
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the genuine original SP SAML session", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.SessionID == "session-owner" {
		t.Fatal("retain the real callback session separately from the operator session", err)
	}
	sibling := newNativeSAMLProviderSibling(t, x, nil)
	retired := startProviderDeletionInventorySAML(t, x, "settlement-first-unissued")
	pending := startProviderDeletionInventorySAML(t, x, "settlement-second-unissued")
	// SP source cursors use C text order. Retiring the smaller fresh start
	// guarantees a settled prefix before the remaining pending source.
	if pending < retired {
		retired, pending = pending, retired
	}
	const resumeActor = "settlement-admin"
	f.seedUser(t, tenant, resumeActor)
	var organizationVersionText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2`, tenant, profile.OrganizationID).Scan(&organizationVersionText); err != nil {
		t.Fatal("read the exact organization before adding a distinct current administrator", err)
	}
	organizationVersion, err := strconv.ParseUint(organizationVersionText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(tenant), resumeActor, organization.RoleAdministrator, organizationVersion)
	var currentAdministrator bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.memberships
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND role=$4 AND state='active')`,
		tenant, profile.OrganizationID, resumeActor, string(organization.RoleAdministrator)).Scan(&currentAdministrator); err != nil || !currentAdministrator {
		t.Fatal("establish the second administrator through genuine current organization membership", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit the exact target provider tombstone", err)
	}
	if err := admin.RetireUnstartedProviderLogin(ctx, x.start.start.service, profile.ProviderID, deleted.Cascade.CascadeID, retired); err != nil {
		t.Fatal("prove native non-issuance for the first fresh source", err)
	}
	original, err := identity.ParseCommandID(x.started.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[identity.CommandID]bool{original: true, retired: false, pending: false}
	for source, issuance := range want {
		var completed, persistedIssuance bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT l.completed_at IS NOT NULL,
 EXISTS(SELECT 1 FROM organization_sessions.session_issuances i
 WHERE i.tenant_id=l.tenant_id AND i.command_id=decode(translate(l.callback_command_id,'-_','+/')||'==','base64')
 AND i.purpose='identity.sso.saml-acs')
 FROM sso_providers.login_transactions l WHERE l.tenant_id=$1 AND l.provider_id=$2 AND l.start_command_id=$3`,
			tenant, profile.ProviderID, source).Scan(&completed, &persistedIssuance); err != nil || persistedIssuance != issuance || completed != (source != pending) {
			t.Fatal("establish genuine issued, retired and pending native sources before settlement", err)
		}
	}
	var ordered []string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT array_agg(start_command_id ORDER BY start_command_id COLLATE "C")
 FROM sso_providers.login_transactions WHERE tenant_id=$1 AND provider_id=$2`, tenant, profile.ProviderID).Scan(&ordered); err != nil || len(ordered) != 3 {
		t.Fatal("retain the exact three-source SP stream in its native C text order", err)
	}
	for _, source := range ordered {
		if _, exists := want[identity.CommandID(source)]; !exists {
			t.Fatal("the ordered stream contains an unrelated source")
		}
	}
	if _, ok := any(admin).(providerDeletionSessionBatchSettler); !ok {
		t.Fatal("native provider deletion has no resumable session settlement operation")
	}
	settlementBase := x.start.start.enable.base
	selectSettlement := func() providerDeletionSessionBatchSettler {
		t.Helper()
		reconstructed := nativeProviderDeletionService(t, settlementBase, false)
		enabler, ok := any(reconstructed).(providerDeletionSessionSettlementEnabler)
		if !ok {
			t.Fatal("native provider deletion cannot explicitly select session settlement")
		}
		enabled, err := enabler.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("select settlement on a reconstructed current provider administrator", err)
		}
		settler, ok := any(enabled).(providerDeletionSessionBatchSettler)
		if !ok {
			t.Fatal("the selected provider owner lost native session settlement")
		}
		return settler
	}
	settler := selectSettlement()
	revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 370,
	}, Version: 861}).Load(ctx)
	if err != nil || len(revocations) != 3 {
		t.Fatal("load the missing native one-session revocation journal", err)
	}
	installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "organization_sessions", Version: 862, ValidationVersion: 863, PreviousConstraint: "session_revocations_purpose_check",
	})
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 864})
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$2),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.provider_id) FROM sso_providers.providers p WHERE p.tenant_id=$1),
 'sibling_sources',(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.start_command_id) FROM sso_providers.login_transactions l WHERE l.tenant_id=$1 AND l.provider_id=$3),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$4),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$4))`,
			tenant, exact.SessionID, sibling.Profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe retained sibling authority, issuances and unacknowledged deletion", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		observed := readPreserved()
		defer clear(observed)
		if !bytes.Equal(preserved, observed) || x.calls != 1 {
			t.Fatal("settlement changed sibling authority, original issuance, provider custody or deletion acknowledgements")
		}
		var pendingDeletion bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$1 AND c.state='pending'
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u
 WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))`, rawCascade).Scan(&pendingDeletion); err != nil || !pendingDeletion {
			t.Fatal("stream exhaustion must not acknowledge a consumer or complete provider deletion", err)
		}
	}
	query := ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1, Login: x.start.start.service}
	if result, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrUnavailable) || result.Progress != (ssopg.ProviderDeletionSessionSettlementProgress{}) || result.UnresolvedSource != "" {
		t.Fatal("an absent settlement migration must fail closed without advancing or exposing a source", err)
	}
	assertPreserved()
	store, err := sessionpg.NewRepository(f.pool, x.start.start.config.Session)
	if err != nil {
		t.Fatal(err)
	}
	if current, err := store.Get(ctx, tenant, exact.SessionID); err != nil || current.Revoked || current.FamilyRevoked {
		t.Fatal("a missing settlement migration changed original session authority", err)
	}
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 865})
	lossPool, fault := providerLossPool(t, f, ".provider_deletion_session_revocation_links")
	lossy, err := ssopg.NewProviderService(lossPool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose original administration through the native lost-acknowledgement fixture", err)
	}
	lossy, err = lossy.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal("bind the lost-acknowledgement caller to the exact original organization", err)
	}
	lossy, err = nativeProviderDeletionService(t, lossy, false).WithProviderDeletionSessionSettlement()
	if err != nil {
		t.Fatal("select atomic native revocation links on the original administrator", err)
	}
	lost, err := lossy.ApplyProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID,
		deleted.Cascade.Generation, issued.Completion.Binding.CommandID)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Outcome != identity.CommitOutcomeUnknown || lost.Binding.CommandID != unknown.CommandID || lost.Binding.ActorID != "owner" {
		t.Fatal("the lost revocation commit acknowledgement must retain its original administrator and unknown result", err)
	}
	var atomicLink, noCheckpoint bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_revocation_links l
 JOIN organization_sessions.session_revocations r ON r.tenant_id=$1 AND r.command_id=l.revocation_command_id
 WHERE l.cascade_id=$2 AND l.generation=$3::numeric AND l.consumer_id='identity/session'
 AND l.issuance_command_id=decode(translate($4,'-_','+/')||'==','base64')
 AND l.revocation_command_id=decode(translate($5,'-_','+/')||'==','base64')
 AND r.session_id=$6 AND r.before_version=$7 AND r.after_version=$7+1
 AND r.purpose='identity.sso.provider-deletion.session-revoke'),
 NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_progress WHERE cascade_id=$2)`,
		tenant, rawCascade, deleted.Cascade.Generation, string(issued.Completion.Binding.CommandID), string(unknown.CommandID),
		exact.SessionID, exact.Version).Scan(&atomicLink, &noCheckpoint); err != nil || !atomicLink || !noCheckpoint {
		t.Fatal("the native commit with a lost acknowledgement must retain its exact atomic revocation link without fabricating a source checkpoint", err)
	}
	if current, err := store.Get(ctx, tenant, exact.SessionID); err != nil || !current.Revoked || current.FamilyRevoked {
		t.Fatal("the server-committed revocation must already exist before a different administrator resumes", err)
	}
	pruneRevokedSettlementSession(t, x, exact)
	assertPreserved()
	settlementBase, err = ssopg.NewProviderService(f.pool, x.start.start.enable.config, f.auth(string(tenant), resumeActor), "127.0.0.1")
	if err != nil {
		t.Fatal("reconstruct provider administration from the distinct current administrator's real session", err)
	}
	settlementBase, err = settlementBase.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal("bind the resuming administrator to the exact deleted provider's organization", err)
	}
	settler = selectSettlement()
	readProgress := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT coalesce((SELECT to_jsonb(p)
 FROM sso_providers.provider_deletion_session_progress p
 WHERE p.cascade_id=$1 AND p.generation=$2::numeric AND p.consumer_id='identity/session' AND p.stream=1),'null'::jsonb)`,
			rawCascade, deleted.Cascade.Generation).Scan(&state); err != nil {
			t.Fatal("read the exact durable SP settlement checkpoint", err)
		}
		return state
	}
	assertProgress := func(want ssopg.ProviderDeletionSessionSettlementProgress) {
		t.Helper()
		var revision, after, settled string
		var exhausted bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT revision::text,after_source,settled_count::text,exhausted
 FROM sso_providers.provider_deletion_session_progress
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session' AND stream=1`,
			rawCascade, deleted.Cascade.Generation).Scan(&revision, &after, &settled, &exhausted); err != nil ||
			revision != strconv.FormatUint(want.Revision, 10) || after != string(want.After) ||
			settled != strconv.FormatUint(want.SettledCount, 10) || exhausted != want.Exhausted {
			t.Fatal("the returned prefix differs from its exact durable owner-held checkpoint", err)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE SEQUENCE sso_providers.checkpoint_outbox_failure_attempts;
 CREATE FUNCTION sso_providers.reject_checkpoint_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.topic='sso.provider_session_settlement.progressed.v1'
   AND nextval('sso_providers.checkpoint_outbox_failure_attempts')<=2 THEN
   IF NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_progress WHERE revision=1) THEN
    RAISE EXCEPTION 'fixture did not reach provisional checkpoint';
   END IF;
   RAISE EXCEPTION 'controlled checkpoint outbox rollback';
  END IF;
  RETURN NEW;
 END $$;
 CREATE TRIGGER reject_checkpoint_outbox BEFORE INSERT ON outbox_messages
 FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_checkpoint_outbox()`); err != nil {
		t.Fatal("install an isolated late checkpoint failure", err)
	}
	failedCheckpoint, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	var reached bool
	if observeErr := f.pool.Raw().QueryRow(ctx, `SELECT is_called FROM sso_providers.checkpoint_outbox_failure_attempts`).Scan(&reached); err == nil ||
		observeErr != nil || !reached || failedCheckpoint.Checkpoint.Outcome == identity.CommitOutcomeCommitted || string(readProgress()) != "null" {
		t.Fatal("late rollback must reach provisional checkpoint but retain no durable progress", err, observeErr)
	}
	retainedFailure, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	var prior identity.NotCommittedError
	if !errors.As(err, &prior) || prior.CommandID == "" || prior.CommandID != retainedFailure.Checkpoint.Binding.CommandID ||
		retainedFailure.Checkpoint.Outcome != identity.CommitOutcomeNotCommitted || string(readProgress()) != "null" {
		t.Fatal("repeat must prove the original checkpoint noncommit without silently starting a successor", err)
	}
	badRetry := query
	badRetry.FailedCheckpoint = unknown.CommandID // belongs to the native revocation, not this checkpoint
	if result, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, badRetry); err == nil ||
		result.Checkpoint.Outcome == identity.CommitOutcomeCommitted || string(readProgress()) != "null" {
		t.Fatal("an unrelated native command must not select a checkpoint successor", err)
	}
	successor := query
	successor.FailedCheckpoint = prior.CommandID
	secondFailure, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, successor)
	var successorReached bool
	if observeErr := f.pool.Raw().QueryRow(ctx, `SELECT last_value=2 FROM sso_providers.checkpoint_outbox_failure_attempts`).Scan(&successorReached); err == nil ||
		observeErr != nil || !successorReached || secondFailure.Checkpoint.Outcome == identity.CommitOutcomeCommitted || string(readProgress()) != "null" {
		t.Fatal("the first authorized successor must reach its own controlled rollback and preserve the original cursor", err, observeErr)
	}
	retainedSuccessor, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, successor)
	var priorSuccessor identity.NotCommittedError
	if !errors.As(err, &priorSuccessor) || priorSuccessor.CommandID == "" || priorSuccessor.CommandID == prior.CommandID ||
		priorSuccessor.CommandID != retainedSuccessor.Checkpoint.Binding.CommandID ||
		retainedSuccessor.Checkpoint.Outcome != identity.CommitOutcomeNotCommitted || string(readProgress()) != "null" {
		t.Fatal("repeat must prove the exact successor's noncommit without advancing", err)
	}
	query.FailedCheckpoint = priorSuccessor.CommandID
	var progress ssopg.ProviderDeletionSessionSettlementProgress
	blocked := false
	settled := 0
	for attempt := 0; attempt < 5; attempt++ {
		query.ExpectedRevision = progress.Revision
		checkpoint := readProgress()
		result, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
		if err != nil {
			t.Fatal("settle the next bounded native source prefix", err)
		}
		if query.FailedCheckpoint != "" {
			if result.Checkpoint.Binding.CommandID == "" || result.Checkpoint.Binding.CommandID == query.FailedCheckpoint {
				t.Fatal("a proved checkpoint noncommit must yield a distinct committed successor")
			}
			query.FailedCheckpoint = ""
		}
		if !blocked && identity.CommandID(ordered[settled]) == pending {
			if result.UnresolvedSource != pending || result.Progress != progress || progress.SettledCount == 0 {
				t.Fatal("a pending source must remain unresolved without advancing the previously settled prefix")
			}
			before := readProgress()
			if !bytes.Equal(checkpoint, before) {
				t.Fatal("encountering pending custody advanced the durable cursor or revision")
			}
			clear(checkpoint)
			assertProgress(progress)
			settler = selectSettlement()
			repeated, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
			after := readProgress()
			if err != nil || repeated.UnresolvedSource != pending || repeated.Progress != progress || !bytes.Equal(before, after) {
				t.Fatal("reconstructing the provider owner advanced an unresolved durable cursor or revision", err)
			}
			clear(before)
			clear(after)
			assertProgress(progress)
			if err := admin.RetireUnstartedProviderLogin(ctx, x.start.start.service, profile.ProviderID, deleted.Cascade.CascadeID, pending); err != nil {
				t.Fatal("recover pending native custody through its supported retirement operation", err)
			}
			settler = selectSettlement()
			blocked = true
			continue
		}
		clear(checkpoint)
		settled++
		if result.UnresolvedSource != "" || result.Progress.SettledCount != uint64(settled) || result.Progress.After != identity.CommandID(ordered[settled-1]) || result.Progress.Revision <= progress.Revision || result.Progress.Exhausted != (settled == len(ordered)) {
			t.Fatal("the owner-held checkpoint did not advance by exactly one genuinely settled C-ordered source")
		}
		if result.Checkpoint.Validate() != nil || result.Checkpoint.Outcome != identity.CommitOutcomeCommitted ||
			result.Checkpoint.Binding.ActorID != resumeActor || result.Checkpoint.Binding.UserID != resumeActor {
			t.Fatal("each resumed prefix must commit under the genuinely different current administrator")
		}
		progress = result.Progress
		assertProgress(progress)
		before := readProgress()
		stale := query
		stale.ExpectedRevision = progress.Revision - 1
		if _, err := settler.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, stale); !errors.Is(err, sso.ErrConflict) {
			t.Fatal("a stale expected revision must not acquire another source", err)
		}
		after := readProgress()
		if !bytes.Equal(before, after) {
			t.Fatal("a stale expected revision changed the durable checkpoint")
		}
		clear(before)
		clear(after)
		assertProgress(progress)
		assertPreserved()
		if progress.Exhausted {
			break
		}
	}
	if !blocked || settled != 3 || !progress.Exhausted {
		t.Fatal("native retirement and owner reconstruction failed to resume the entire bounded SP stream")
	}
	if _, err := store.Get(ctx, tenant, exact.SessionID); !errors.Is(err, sessionpg.ErrRecordAbsent) {
		t.Fatal("settlement must not restore the exact pruned session", err)
	}
	var revocationsCount, audits, events, links int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.session_revocations WHERE tenant_id=$1 AND session_id=$2 AND before_version=$3 AND after_version=$3+1 AND purpose='identity.sso.provider-deletion.session-revoke'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-revoke' AND subject_id=$2 AND outcome=1),
 (SELECT count(*) FROM organization_sessions.session_revocations r JOIN identity_outbox_bindings b ON b.tenant_id=r.tenant_id AND b.command_id=r.command_id
 JOIN outbox_messages m ON m.id=b.effect_id WHERE r.tenant_id=$1 AND r.session_id=$2 AND r.purpose='identity.sso.provider-deletion.session-revoke' AND m.topic='session.revoked.v1'),
 (SELECT count(*) FROM sso_providers.provider_deletion_session_revocation_links l
  JOIN organization_sessions.session_revocations r ON r.tenant_id=$1 AND r.command_id=l.revocation_command_id
  WHERE l.cascade_id=$4 AND l.generation=1 AND l.consumer_id='identity/session' AND r.session_id=$2
   AND l.issuance_command_id=decode(translate($5,'-_','+/')||'==','base64'))`,
		tenant, exact.SessionID, exact.Version, rawCascade, string(issued.Completion.Binding.CommandID)).Scan(&revocationsCount, &audits, &events, &links); err != nil || revocationsCount != 1 || audits != 1 || events != 1 || links != 1 {
		t.Fatal("resume must retain exactly one linked native revocation, successful audit and session event", err)
	}
	assertPreserved()
}
