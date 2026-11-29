//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionSessionAcknowledgement(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f, profile := x.start.start.enable.f, x.start.profiles[0]
	ctx, tenant := f.ctx, x.start.start.config.TenantID
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the genuine SP SAML session before provider deletion", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.SessionID == "session-owner" {
		t.Fatal("retain the original issued session separately from the administrator", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationMigrationSource{Version: 860})
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 861, SAMLIDPVersion: 862})
	revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 370,
	}, Version: 863}).Load(ctx)
	if err != nil || len(revocations) != 3 {
		t.Fatal("load the native one-session revocation journal", err)
	}
	installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "organization_sessions", Version: 864, ValidationVersion: 865, PreviousConstraint: "session_revocations_purpose_check",
	})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 866, SAMLIDPVersion: 868})
	installProviderDeletionSessionSourceManifest(t, f)
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionAcknowledgementMigrationSource{Schema: "organization_sessions", Version: 869})
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x28, 0x39})
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderDeletionSessionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	}
	selectService := func(base *ssopg.ProviderService) *ssopg.ProviderService {
		t.Helper()
		selected := selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, base, false))
		selected, err = selected.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("select real source settlement", err)
		}
		selected, err = selected.WithProviderDeletionSessionAcknowledgement(config)
		if err != nil {
			t.Fatal("select signed native session acknowledgements", err)
		}
		return selected
	}
	admin := selectService(x.start.start.enable.base)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the real deletion and its frozen SAML source manifest", err)
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	manifest, err := admin.ObserveProviderDeletionSessionSourceManifest(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation)
	if err != nil || !manifest.SP || !manifest.IDP {
		t.Fatal("the original SAML deletion must require both native source streams", err)
	}
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$2),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$3),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$3),
 'manifest',(SELECT to_jsonb(m) FROM sso_providers.provider_deletion_session_source_manifests m WHERE m.cascade_id=$3),
 'other_sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1 AND s.session_id<>$4),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'sources',(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.start_command_id) FROM sso_providers.login_transactions l WHERE l.tenant_id=$1),
 'idp_sources',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.confirmation_id) FROM sso_providers.saml_idp_confirmations i WHERE i.tenant_id=$1))`,
			tenant, profile.ProviderID, rawCascade, exact.SessionID).Scan(&state); err != nil {
			t.Fatal("observe provider, other consumer and original issuance custody", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	assertPreserved := func() {
		t.Helper()
		after := readPreserved()
		defer clear(after)
		if !bytes.Equal(preserved, after) || x.calls != 1 {
			t.Fatal("session acknowledgement changed provider, consumer, source or sibling authority, or contacted the provider")
		}
		assertProviderDeletionSessionSourceManifestPending(t, f, deleted)
	}
	assertIncomplete := func() {
		t.Helper()
		result, err := admin.AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
		if !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionAcknowledgementResult{}) {
			t.Fatal("an unsettled required SAML stream must not produce a committed acknowledgement", err)
		}
		var absent bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM organization_sessions.sso_provider_deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2)`, tenant, rawCascade).Scan(&absent); err != nil || !absent {
			t.Fatal("premature acknowledgement persisted a final session checkpoint", err)
		}
		assertPreserved()
	}
	assertIncomplete()
	sp, err := admin.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1, Login: x.start.start.service})
	if err != nil || !sp.Progress.Exhausted || sp.Progress.Revision != 1 || sp.Progress.SettledCount != 1 || sp.UnresolvedSource != "" || sp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle and revoke the genuine original SP issuance through the public owner", err)
	}
	assertIncomplete()
	var idpEmpty bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM sso_providers.saml_idp_confirmations WHERE tenant_id=$1 AND provider_id=$2)`, tenant, profile.ProviderID).Scan(&idpEmpty); err != nil || !idpEmpty {
		t.Fatal("establish the genuinely empty installed IdP source stream", err)
	}
	idp, err := admin.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionIDP, Limit: 1})
	if err != nil || idp.Progress != (ssopg.ProviderDeletionSessionSettlementProgress{Revision: 1, Exhausted: true}) || idp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle the genuinely empty required IdP stream through its public owner", err)
	}
	assertPreserved()
	store, err := sessionpg.NewRepository(f.pool, x.start.start.config.Session)
	if err != nil {
		t.Fatal(err)
	}
	if current, err := store.Get(ctx, tenant, exact.SessionID); err != nil || !current.Revoked || current.FamilyRevoked {
		t.Fatal("both-stream settlement must retain the exact local session revocation", err)
	}
	var databaseBefore time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseBefore); err != nil {
		t.Fatal(err)
	}
	lossPool, fault := providerLossPool(t, f, `INSERT INTO "organization_sessions".sso_provider_deletion_acknowledgements`)
	lossBase, err := ssopg.NewProviderService(lossPool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose acknowledgement through the native lost-commit-response fixture", err)
	}
	lossBase, err = lossBase.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectService(lossBase).AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID ||
		!reflect.DeepEqual(lost.Receipt, sessionpg.SSOProviderDeletionAcknowledgementReceipt{}) {
		t.Fatal("losing the actual final COMMIT response must retain the exact unknown command without a provisional signed receipt", err)
	}
	scope := sessionpg.SSOProviderDeletionAcknowledgementScope{
		OrganizationID: string(profile.OrganizationID), ProviderID: string(profile.ProviderID), CascadeID: identity.CascadeID(deleted.Cascade.CascadeID), Generation: deleted.Cascade.Generation,
	}
	beforeRetry, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, tenant, scope, config.Keys)
	if err != nil || beforeRetry.SPRevision != sp.Progress.Revision || beforeRetry.IDPRevision != idp.Progress.Revision {
		t.Fatal("the independent primary must already retain the signature-verified final row before recovery", err)
	}
	var committed, audits, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.sso_provider_deletion_acknowledgements a
 JOIN identity.commands j ON j.command_id=a.command_id AND j.tenant_id=a.tenant_id AND j.purpose=a.purpose
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND j.command_id=decode(translate($3,'-_','+/')||'==','base64') AND j.state='committed'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-ack' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_session_settlement.acknowledged.v1')`, tenant, rawCascade, string(unknown.CommandID)).
		Scan(&committed, &audits, &events); err != nil || committed != 1 || audits != 1 || events != 1 {
		t.Fatal("the server must have atomically committed the original acknowledgement, command, successful audit and lifecycle event before retry", err)
	}
	assertPreserved()
	result, err := admin.AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Feature == nil ||
		result.Command.Feature.Operation != sessionpg.SSOProviderDeletionAcknowledgementOperation() || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 ||
		result.Command.Binding != lost.Command.Binding || !reflect.DeepEqual(result.Receipt, beforeRetry) ||
		result.Receipt.SPRevision != sp.Progress.Revision || result.Receipt.IDPRevision != idp.Progress.Revision {
		var receipts, commands, audits, events int
		observeErr := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization_sessions.sso_provider_deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider-deletion.session-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.session-ack' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_session_settlement.acknowledged.v1')`, tenant, rawCascade).
			Scan(&receipts, &commands, &audits, &events)
		t.Fatalf("commit one signed session acknowledgement covering both exact settled revisions: outcome=%v receipts=%d committed_commands=%d success_audits=%d events=%d observe_error=%v error=%v",
			result.Command.Outcome, receipts, commands, audits, events, observeErr, err)
	}
	wire, err := result.Receipt.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal("authenticate the canonical receipt using the retained evidence key", err)
	}
	var retainedWire []byte
	var occurred, databaseAfter time.Time
	var trigger string
	var schema, count int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,clock_timestamp(),c.trigger_event_id,c.trigger_schema_version,
 (SELECT count(*) FROM organization_sessions.sso_provider_deletion_acknowledgements r WHERE r.tenant_id=a.tenant_id AND r.cascade_id=a.cascade_id AND r.generation=a.generation)
 FROM organization_sessions.sso_provider_deletion_acknowledgements a
 JOIN sso_providers.provider_deletion_cascades c USING(cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3`, tenant, rawCascade, deleted.Cascade.Generation).
		Scan(&retainedWire, &occurred, &databaseAfter, &trigger, &schema, &count); err != nil || count != 1 || !bytes.Equal(wire, retainedWire) || occurred.Before(databaseBefore) || occurred.After(databaseAfter) {
		t.Fatal("retain one canonical acknowledgement at the actual PostgreSQL occurrence time", err)
	}
	clear(retainedWire)
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(deleted.Cascade.CascadeID) || record.Generation != deleted.Cascade.Generation || record.ConsumerID != "identity/session" || record.ContractVersion != 1 ||
		record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventID != trigger || record.EventSchemaMajor != uint16(schema) || record.EventSchemaMinor != 0 ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.LimitationCode != "" || record.EvidenceKeyVersion != 7 || record.OccurredAtMicroseconds != occurred.UnixMicro() {
		t.Fatal("the signed receipt must bind the exact retained trigger, schema, generation, contract and database time")
	}
	read, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, tenant, scope, config.Keys)
	if err != nil || !reflect.DeepEqual(read, result.Receipt) {
		t.Fatal("reconstruct the same signature-verified receipt from the durable session owner", err)
	}
	base, err := ssopg.NewProviderService(f.pool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	readFinal := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.command_id) FROM organization_sessions.sso_provider_deletion_acknowledgements a),
 (SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM outbox_messages m),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.stream) FROM sso_providers.provider_deletion_session_progress p),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM organization_sessions.session_revocations r))`).Scan(&state); err != nil {
			t.Fatal("observe final acknowledgement, native journals and successful effects", err)
		}
		return state
	}
	final := readFinal()
	defer clear(final)
	for range 2 {
		replay, err := selectService(base).AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(replay, result) {
			t.Fatal("a reconstructed service must replay the original command and canonical signed acknowledgement", err)
		}
		after := readFinal()
		unchanged := bytes.Equal(final, after)
		clear(after)
		if !unchanged {
			t.Fatal("canonical replay duplicated an acknowledgement, checkpoint, revocation, command or successful effect")
		}
		assertPreserved()
	}
}
