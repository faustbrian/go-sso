//go:build integration

package postgres_test

import (
	"bytes"
	"context"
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
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNativeProviderDeletionSessionConsumerApplication(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f, profile := x.start.start.enable.f, x.start.profiles[0]
	ctx, tenant := f.ctx, x.start.start.config.TenantID
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the genuine native SAML session before admitting provider deletion", err)
	}
	exact, err := issued.Issuance.Session.Bindings()
	if err != nil || exact.SessionID == "session-owner" {
		t.Fatal("retain the provider-derived session separately from the deletion administrator", err)
	}
	installNativeProviderDeletionHistory(t, f, false)
	installSAMLIDPStorage(t, f, ssopg.SAMLIDPConfirmationMigrationSource{Version: 860})
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 861, SAMLIDPVersion: 862})
	revocations, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
		Base: sessionpg.MigrationSource{Schema: "organization_sessions", Version: 20}, Version: 370,
	}, Version: 863}).Load(ctx)
	if err != nil || len(revocations) != 3 {
		t.Fatal("load the native session revocation journal", err)
	}
	installSAMLIDPStorage(t, f, migrationList(revocations[2:]))
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "organization_sessions", Version: 864, ValidationVersion: 865, PreviousConstraint: "session_revocations_purpose_check",
	})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 866, SAMLIDPVersion: 868})
	installProviderDeletionSessionSourceManifest(t, f)
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionAcknowledgementMigrationSource{Schema: "organization_sessions", Version: 869})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 870, ValidationVersion: 871})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheProgressMigrationSource{Version: 872})
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x28, 0x39})
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderDeletionSessionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	}
	selectService := func(base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
		t.Helper()
		selected := selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, base, deny))
		selected, err := selected.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("select native session settlement", err)
		}
		selected, err = selected.WithProviderDeletionSessionAcknowledgement(config)
		if err != nil {
			t.Fatal("select the session owner's signed acknowledgement", err)
		}
		selected, err = selected.WithProviderDeletionSessionConsumerApplication()
		if err != nil {
			t.Fatal("select provider-owner application of the signed session receipt", err)
		}
		return selected
	}
	admin := selectService(x.start.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the actual provider deletion and frozen nine-consumer generation", err)
	}
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(deleted.Cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	readApplication := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.purpose='identity.sso.provider-deletion.apply-session-ack'),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a WHERE a.action='identity.sso.provider-deletion.apply-session-ack' AND a.outcome=1),
 'events',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM outbox_messages m WHERE m.topic='sso.provider_session_settlement.applied.v1'))`, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe owner application and its native command, successful audit and event", err)
		}
		return state
	}
	pending := readApplication()
	defer clear(pending)
	assertNoApplication := func() {
		t.Helper()
		after := readApplication()
		defer clear(after)
		if !bytes.Equal(pending, after) {
			t.Fatal("a denied or premature application changed a consumer or left an owner command or successful effect")
		}
	}
	denied := selectService(x.start.start.enable.base, true)
	if result, err := denied.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
		t.Fatal("current authorization must deny application before receipt lookup or owner effects", err)
	}
	assertNoApplication()
	if result, err := admin.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
		t.Fatal("a provider owner without the real session receipt must return conflict and no provisional application", err)
	}
	assertNoApplication()
	sp, err := admin.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1, Login: x.start.start.service})
	if err != nil || !sp.Progress.Exhausted || sp.Progress.SettledCount != 1 || sp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle and durably revoke the actual provider-derived SP session", err)
	}
	idp, err := admin.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionIDP, Limit: 1})
	if err != nil || !idp.Progress.Exhausted || idp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("close the genuinely empty installed IdP source through its public owner", err)
	}
	store, err := sessionpg.NewRepository(f.pool, x.start.start.config.Session)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := store.Get(ctx, tenant, exact.SessionID); err != nil || !observed.Revoked || observed.FamilyRevoked {
		t.Fatal("the actual provider-derived session must be durably revoked before its terminal receipt", err)
	}
	if result, err := admin.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
		t.Fatal("settled source streams without their signed terminal receipt cannot close the owner consumer", err)
	}
	assertNoApplication()
	ack, err := admin.AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	if err != nil || ack.Command.Validate() != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || !ack.Receipt.Acknowledgement.Valid() {
		t.Fatal("commit the actual signed session acknowledgement through the public session owner", err)
	}
	wire, err := ack.Receipt.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil || verified.Record().ConsumerID != "identity/session" || verified.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("independently authenticate the original session receipt before owner application", err)
	}
	assertNoApplication()
	if page, err := admin.ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1}); !errors.Is(err, sso.ErrConflict) || !reflect.DeepEqual(page, ssopg.ProviderDeletionSessionCacheTargetPage{}) {
		t.Fatal("a signed session receipt without provider-owner application must not expose cache targets", err)
	}
	assertNoApplication()
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
		{profile.ProviderID, organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
		{profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
	} {
		result, err := admin.ApplyProviderDeletionSessionAcknowledgement(ctx, scope.provider, scope.cascade, scope.generation, "")
		if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
			t.Fatal("a receipt from another provider, cascade or generation cannot close this consumer", err)
		}
		assertNoApplication()
	}
	if result, err := denied.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
		t.Fatal("the existing signed receipt must not replace current deletion authorization", err)
	}
	assertNoApplication()
	readPreserved := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$2),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$3),
 'other_consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$3 AND u.consumer_id<>'identity/session'),
 'manifest',(SELECT to_jsonb(m) FROM sso_providers.provider_deletion_session_source_manifests m WHERE m.cascade_id=$3),
 'progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.stream) FROM sso_providers.provider_deletion_session_progress p WHERE p.cascade_id=$3),
 'receipt',(SELECT to_jsonb(a) FROM organization_sessions.sso_provider_deletion_acknowledgements a WHERE a.tenant_id=$1 AND a.cascade_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'revocations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM organization_sessions.session_revocations r WHERE r.tenant_id=$1))`, tenant, profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe the retained source receipt, original sessions, provider and eight independent consumers", err)
		}
		return state
	}
	preserved := readPreserved()
	defer clear(preserved)
	var before time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossBase, err := ssopg.NewProviderService(lossPool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose owner application through the native lost-commit-response fixture", err)
	}
	lossBase, err = lossBase.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectService(lossBase, false).ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID ||
		lost.AcknowledgementCommandID != "" || !lost.AppliedAt.IsZero() {
		t.Fatal("losing the actual owner COMMIT response must retain its exact unknown command without provisional application metadata", err)
	}
	rawUnknown := nativeSAMLRetirementIDBytes(t, string(unknown.CommandID))
	defer clear(rawUnknown)
	var alreadyCommitted bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=1 FROM sso_providers.provider_deletion_consumers u
  JOIN identity.commands j ON j.command_id=u.applied_command_id
  WHERE u.cascade_id=$1 AND u.generation=1 AND u.consumer_id='identity/session'
  AND u.state='applied' AND u.applied_command_id=$2 AND u.applied_at IS NOT NULL
  AND j.tenant_id=$3 AND j.purpose='identity.sso.provider-deletion.apply-session-ack' AND j.state='committed')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$3 AND purpose='identity.sso.provider-deletion.apply-session-ack' AND state='committed')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$3 AND action='identity.sso.provider-deletion.apply-session-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_session_settlement.applied.v1')`, rawCascade, rawUnknown, tenant).Scan(&alreadyCommitted); err != nil || !alreadyCommitted {
		t.Fatal("the independent primary must retain one actual committed owner application and its successful effects before recovery", err)
	}
	reconstruct := func() *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.start.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal("reconstruct the provider owner on the ordinary primary pool", err)
		}
		base, err = base.ForOrganization(string(profile.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		return selectService(base, false)
	}
	result, err := reconstruct().ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Feature == nil ||
		result.Command.Binding.OperationID != "identity.sso.provider-deletion.apply-session-ack" || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 ||
		result.Command.Binding != lost.Command.Binding || result.Command.Binding.CommandID != unknown.CommandID ||
		result.AcknowledgementCommandID != ack.Command.Binding.CommandID || result.Command.Binding.CommandID == ack.Command.Binding.CommandID || result.AppliedAt.IsZero() {
		t.Fatal("recover the exact committed owner command and original receipt reference through the ordinary pool", err)
	}
	rawOwner := nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))
	rawAck := nativeSAMLRetirementIDBytes(t, string(ack.Command.Binding.CommandID))
	defer clear(rawOwner)
	defer clear(rawAck)
	var appliedAt, after time.Time
	var digest []byte
	var applied bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.applied_at,clock_timestamp(),u.session_ack_digest,
 u.state='applied' AND u.applied_command_id=$4 AND u.session_ack_command_id=$5
 AND j.state='committed' AND j.purpose='identity.sso.provider-deletion.apply-session-ack'
 AND j.tenant_id=$1 AND a.command_id=$5 AND a.purpose='identity.sso.provider-deletion.session-ack'
 AND a.acknowledgement=$6
 AND NOT p.enabled AND p.deletion_cascade_id=c.cascade_id AND c.state='pending'
 AND (SELECT count(*)=8 AND bool_and(v.state='pending') FROM sso_providers.provider_deletion_consumers v
  WHERE v.cascade_id=u.cascade_id AND v.generation=u.generation AND v.consumer_id<>'identity/session')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.apply-session-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_session_settlement.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_consumers u
 JOIN sso_providers.provider_deletion_cascades c USING(cascade_id,generation)
 JOIN sso_providers.providers p ON p.tenant_id=$1 AND p.provider_id=$2 AND p.deletion_cascade_id=c.cascade_id
 JOIN identity.commands j ON j.command_id=u.applied_command_id
 JOIN organization_sessions.sso_provider_deletion_acknowledgements a ON a.tenant_id=$1 AND (a.cascade_id,a.generation)=(u.cascade_id,u.generation)
 WHERE u.cascade_id=$3 AND u.generation=1 AND u.consumer_id='identity/session'`, tenant, profile.ProviderID, rawCascade, rawOwner, rawAck, wire).
		Scan(&appliedAt, &after, &digest, &applied); err != nil || !applied || !appliedAt.Equal(result.AppliedAt) || appliedAt.Before(before) || appliedAt.After(after) {
		t.Fatal("retain the originating signed receipt and committed owner command at PostgreSQL time without terminalizing the provider", err)
	}
	defer clear(digest)
	record := verified.Record()
	if !bytes.Equal(digest, record.Digest[:]) {
		t.Fatal("the owner must retain the original authenticated acknowledgement digest, not a manufactured replacement")
	}
	final := readApplication()
	defer clear(final)
	if replayed, err := denied.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(replayed, ssopg.ProviderDeletionSessionConsumerApplicationResult{}) {
		t.Fatal("a committed application must not disclose the original result without current deletion authority", err)
	}
	for _, mutation := range []string{
		`UPDATE sso_providers.provider_deletion_consumers SET session_ack_digest=decode(repeat('7a',32),'hex') WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session'`,
		`UPDATE sso_providers.provider_deletion_consumers SET state='pending',applied_command_id=NULL,session_ack_command_id=NULL,session_ack_digest=NULL,applied_at=NULL WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session'`,
		`DELETE FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='identity/session'`,
	} {
		_, err := f.pool.Raw().Exec(ctx, mutation, rawCascade)
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "provider_deletion_consumers_session_application_guard" {
			t.Fatal("the database must reject replacement, reopening or deletion of the exact applied consumer proof", err)
		}
		application := readApplication()
		unchanged := bytes.Equal(final, application)
		clear(application)
		if !unchanged {
			t.Fatal("a rejected proof mutation changed the retained consumer or owner effects")
		}
	}
	for range 2 {
		fresh := reconstruct()
		replayedAck, err := fresh.AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(replayedAck, ack) {
			t.Fatal("owner application must preserve replay of the original session command and signed receipt", err)
		}
		replayed, err := fresh.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(replayed, result) {
			t.Fatal("a reconstructed service must replay the original owner command and application time", err)
		}
		application, retained := readApplication(), readPreserved()
		unchanged := bytes.Equal(final, application) && bytes.Equal(preserved, retained)
		clear(application)
		clear(retained)
		if !unchanged || x.calls != 1 {
			t.Fatal("replay duplicated owner effects, changed retained authority or contacted the provider")
		}
	}
	var rawRevocation []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT l.revocation_command_id
 FROM sso_providers.provider_deletion_session_revocation_links l
 JOIN organization_sessions.session_issuances i ON i.tenant_id=$1 AND i.command_id=l.issuance_command_id
 JOIN organization_sessions.session_revocations r ON r.tenant_id=i.tenant_id AND r.command_id=l.revocation_command_id AND r.session_id=i.session_id
 WHERE l.cascade_id=$2 AND l.generation=$3::numeric AND l.issuance_command_id=$4
 AND i.session_id=$5 AND i.purpose='identity.sso.saml-acs'
 AND r.purpose='identity.sso.provider-deletion.session-revoke'`,
		tenant, rawCascade, deleted.Cascade.Generation, x.binary, exact.SessionID).Scan(&rawRevocation); err != nil {
		t.Fatal("retain the original native session, issuance and exact atomic revocation binding for cache cleanup", err)
	}
	defer clear(rawRevocation)
	wantTarget := ssopg.ProviderDeletionSessionCacheTarget{
		IssuanceCommandID:   issued.Issuance.CommandID,
		RevocationCommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(rawRevocation)),
		SessionID:           exact.SessionID,
	}
	page, err := reconstruct().ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1})
	if err != nil || len(page.Targets) != 1 || page.Targets[0] != wantTarget || page.Next != "" {
		t.Fatal("an applied session consumer must expose only its exact committed native cache-target binding", err)
	}
	pruneRevokedSettlementSession(t, x, exact)
	pruned := readPreserved()
	defer clear(pruned)
	for range 2 {
		observed, err := reconstruct().ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
			ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1})
		if err != nil || !reflect.DeepEqual(observed, page) {
			t.Fatal("native expiry must not remove or replace the exact historical cache target on repeated observation", err)
		}
		exhausted, err := reconstruct().ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
			ssopg.ProviderDeletionSessionCacheTargetQuery{After: wantTarget.IssuanceCommandID, Limit: 1})
		if err != nil || len(exhausted.Targets) != 0 || exhausted.Next != "" {
			t.Fatal("the exact exclusive issuance cursor must exhaust the cache targets without a continuation", err)
		}
	}
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
		{profile.ProviderID, organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
		{profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
	} {
		observed, err := admin.ListProviderDeletionSessionCacheTargets(ctx, scope.provider, scope.cascade, scope.generation,
			ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1})
		if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(observed, ssopg.ProviderDeletionSessionCacheTargetPage{}) {
			t.Fatal("another provider, cascade or generation must not disclose the historical cache target", err)
		}
	}
	if observed, err := denied.ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1}); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(observed, ssopg.ProviderDeletionSessionCacheTargetPage{}) {
		t.Fatal("historical cache-target observation still requires current deletion authority", err)
	}
	var cachePending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(state='pending')
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey'`,
		rawCascade, deleted.Cascade.Generation).Scan(&cachePending); err != nil || !cachePending {
		t.Fatal("observing expired-session cache targets must not acknowledge the independent cache consumer", err)
	}
	application, retained := readApplication(), readPreserved()
	unchanged := bytes.Equal(final, application) && bytes.Equal(pruned, retained)
	clear(application)
	clear(retained)
	if !unchanged || x.calls != 1 {
		t.Fatal("cache-target observation changed retained authority, owner effects or contacted the provider")
	}
	if page, err := admin.ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{After: commandID(t), Limit: 1}); !errors.Is(err, sso.ErrInvalidInput) || len(page.Targets) != 0 || page.Next != "" {
		t.Fatal("a cursor not retained by the exact generation must not skip its targets", err)
	}
	cacheKey := nativeProviderDeletionCacheKey{tenant: tenant, session: exact.SessionID}
	operatorKey := nativeProviderDeletionCacheKey{tenant: tenant, session: "session-owner"}
	otherTenantKey := nativeProviderDeletionCacheKey{tenant: "another-tenant", session: exact.SessionID}
	cache := &nativeProviderDeletionCacheInvalidator{
		digest: [32]byte{0x83, 0x25}, loseReply: true,
		entries: map[nativeProviderDeletionCacheKey]bool{cacheKey: true, operatorKey: true, otherTenantKey: true},
	}
	selectCache := func(service *ssopg.ProviderService, boundary *nativeProviderDeletionCacheInvalidator) *ssopg.ProviderService {
		t.Helper()
		selected, err := service.WithProviderDeletionSessionCacheInvalidation(boundary)
		if err != nil {
			t.Fatal("select the explicitly fault-injecting external cache boundary", err)
		}
		return selected
	}
	readCacheProgress := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(p)), '[]'::jsonb)
 FROM sso_providers.provider_deletion_session_cache_progress p WHERE p.cascade_id=$1 AND p.generation=$2::numeric`,
			rawCascade, deleted.Cascade.Generation).Scan(&state); err != nil {
			t.Fatal("observe native durable cache progress separately from the external boundary", err)
		}
		return state
	}
	assertCacheAuthorityPreserved := func() {
		t.Helper()
		application, retained := readApplication(), readPreserved()
		defer clear(application)
		defer clear(retained)
		if !bytes.Equal(final, application) || !bytes.Equal(pruned, retained) || x.calls != 1 {
			t.Fatal("cache work changed the provider, signed session proof, independent consumers or original provider calls")
		}
		if cache.entries[cacheKey] || !cache.entries[operatorKey] || !cache.entries[otherTenantKey] || len(cache.entries) != 2 {
			t.Fatal("exact invalidation must preserve another session and the same session identifier in another tenant")
		}
	}
	cacheBefore := readCacheProgress()
	defer clear(cacheBefore)
	query := ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1}
	unavailable, err := selectCache(reconstruct(), cache).SettleProviderDeletionSessionCacheBatch(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	if !errors.Is(err, sso.ErrUnavailable) || unavailable.UnresolvedIssuance != wantTarget.IssuanceCommandID ||
		unavailable.Progress != (ssopg.ProviderDeletionSessionCacheProgress{}) ||
		!reflect.DeepEqual(unavailable.Checkpoint, identity.CommandResult{}) ||
		!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{cacheKey}) {
		t.Fatal("a lost cache reply after actual invalidation must expose the exact unresolved issuance without durable progress", err)
	}
	cacheAfterFailure := readCacheProgress()
	defer clear(cacheAfterFailure)
	if !bytes.Equal(cacheBefore, cacheAfterFailure) {
		t.Fatal("an unconfirmed external invalidation must not advance its native checkpoint")
	}
	assertCacheAuthorityPreserved()
	settled, err := selectCache(reconstruct(), cache).SettleProviderDeletionSessionCacheBatch(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	wantProgress := ssopg.ProviderDeletionSessionCacheProgress{
		Revision: 1, InvalidatedCount: 1, After: wantTarget.IssuanceCommandID, Exhausted: true,
	}
	if err != nil || settled.Progress != wantProgress || settled.UnresolvedIssuance != "" ||
		settled.Checkpoint.Validate() != nil || settled.Checkpoint.Outcome != identity.CommitOutcomeCommitted ||
		!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{cacheKey, cacheKey}) {
		t.Fatal("a reconstructed retry must safely repeat the exact expired-session target and commit one exhausted prefix", err)
	}
	rawCheckpoint := nativeSAMLRetirementIDBytes(t, string(settled.Checkpoint.Binding.CommandID))
	defer clear(rawCheckpoint)
	var checkpointBound bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(
 revision=1 AND invalidated_count=1 AND exhausted AND after_issuance=$3 AND last_command_id=$4
 AND projection_digest=$5 AND session_ack_digest=$6)
 FROM sso_providers.provider_deletion_session_cache_progress WHERE cascade_id=$1 AND generation=$2::numeric`,
		rawCascade, deleted.Cascade.Generation, x.binary, rawCheckpoint, cache.digest[:], record.Digest[:]).Scan(&checkpointBound); err != nil || !checkpointBound {
		t.Fatal("native progress must retain the original issuance cursor, projection, signed session digest and exact committed command", err)
	}
	assertCacheAuthorityPreserved()
	cacheFinal := readCacheProgress()
	defer clear(cacheFinal)
	if stale, err := selectCache(reconstruct(), cache).SettleProviderDeletionSessionCacheBatch(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrConflict) || stale.Progress != wantProgress {
		t.Fatal("a stale revision must report durable progress without another invalidation", err)
	}
	query.ExpectedRevision = wantProgress.Revision
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
		{profile.ProviderID, organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
		{profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
	} {
		observed, err := selectCache(reconstruct(), cache).SettleProviderDeletionSessionCacheBatch(ctx,
			scope.provider, scope.cascade, scope.generation, query)
		if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(observed, ssopg.ProviderDeletionSessionCacheInvalidationResult{}) {
			t.Fatal("another provider, cascade or generation must not use the retained cache checkpoint", err)
		}
	}
	if observed, err := selectCache(denied, cache).SettleProviderDeletionSessionCacheBatch(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(observed, ssopg.ProviderDeletionSessionCacheInvalidationResult{}) {
		t.Fatal("exhausted cache progress must still require current deletion authority", err)
	}
	wrongCache := &nativeProviderDeletionCacheInvalidator{digest: [32]byte{0x91}}
	if _, err := selectCache(reconstruct(), wrongCache).SettleProviderDeletionSessionCacheBatch(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrConflict) || len(wrongCache.calls) != 0 {
		t.Fatal("another cache projection must not reuse the original exhausted checkpoint", err)
	}
	for range 2 {
		replayed, err := selectCache(reconstruct(), cache).SettleProviderDeletionSessionCacheBatch(ctx,
			profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
		if err != nil || replayed.Progress != wantProgress || replayed.UnresolvedIssuance != "" {
			t.Fatal("an exhausted reconstructed cache batch must retain the same native progress", err)
		}
	}
	cacheReplayed := readCacheProgress()
	defer clear(cacheReplayed)
	if !bytes.Equal(cacheFinal, cacheReplayed) || !reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{cacheKey, cacheKey}) {
		t.Fatal("stale, rejected and exhausted batches must neither repeat invalidation nor rewrite durable cache progress")
	}
	assertCacheAuthorityPreserved()
	// Remove only this disposable test's journal row to prove that the owner
	// fails closed on incomplete relational evidence. The link is still present.
	if tag, err := f.pool.Raw().Exec(ctx, `DELETE FROM organization_sessions.session_revocations WHERE tenant_id=$1 AND command_id=$2`,
		tenant, rawRevocation); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("establish missing target evidence in the disposable test journal", err)
	}
	if page, err := admin.ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 1}); !errors.Is(err, sso.ErrUnavailable) || len(page.Targets) != 0 || page.Next != "" {
		t.Fatal("an original link without its exact positive journal must fail the entire page", err)
	}
}

func TestNativeProviderDeletionSessionCacheBatchRetainsConfirmedPrefix(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f, profile := x.start.enable.f, x.start.config.Profiles[0]
	ctx, tenant := f.ctx, x.start.config.TenantID
	first, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || first.Completion.Outcome != identity.CommitOutcomeCommitted || first.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the first genuine native OIDC session", err)
	}
	firstSession, err := first.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal("retain the first original native session", err)
	}
	second, err := x.completion.SigninCallback(ctx, x.newAttempt(t, "native-cache-prefix-second-code", nil, time.Time{}))
	if err != nil || second.Completion.Outcome != identity.CommitOutcomeCommitted || second.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || x.posts.Load() != 2 {
		t.Fatal("commit a second genuine native session from the same provider", err)
	}
	secondSession, err := second.Issuance.Session.Bindings()
	if err != nil || secondSession.SessionID == firstSession.SessionID || secondSession.UserID != firstSession.UserID || firstSession.SessionID == "session-owner" || secondSession.SessionID == "session-owner" {
		t.Fatal("retain two distinct original sessions without substituting the current administrator", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 861})
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "organization_sessions", Version: 864, ValidationVersion: 865, PreviousConstraint: "session_revocations_purpose_check",
	})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionSettlementMigrationSource{Version: 866})
	installProviderDeletionSessionSourceManifest(t, f)
	installSAMLIDPStorage(t, f, sessionpg.SSOProviderDeletionAcknowledgementMigrationSource{Schema: "organization_sessions", Version: 869})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 870, ValidationVersion: 871})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheProgressMigrationSource{Version: 872})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 873, ValidationVersion: 874})
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x28, 0x39})
	if err != nil {
		t.Fatal(err)
	}
	config := ssopg.ProviderDeletionSessionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	}
	selectService := func(base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
		t.Helper()
		selected := selectProviderDeletionSessionSourceManifest(t, nativeProviderDeletionService(t, base, deny))
		selected, err = selected.WithProviderDeletionSessionSettlement()
		if err != nil {
			t.Fatal("select native session settlement", err)
		}
		selected, err = selected.WithProviderDeletionSessionAcknowledgement(config)
		if err != nil {
			t.Fatal("select the original signed session acknowledgement", err)
		}
		selected, err = selected.WithProviderDeletionSessionConsumerApplication()
		if err != nil {
			t.Fatal("select provider-owner application of the original receipt", err)
		}
		return selected
	}
	reconstruct := func() *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
		if err != nil {
			t.Fatal("reconstruct the original provider administrator", err)
		}
		base, err = base.ForOrganization(string(profile.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		return selectService(base, false)
	}
	admin := reconstruct()
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the actual two-session provider deletion", err)
	}
	sp, err := admin.SettleProviderDeletionSessionBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 2, Login: x.start.service})
	if err != nil || !sp.Progress.Exhausted || sp.Progress.SettledCount != 2 || sp.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle and revoke both genuine original sessions before cache cleanup", err)
	}
	ack, err := admin.AcknowledgeProviderDeletionSession(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	if err != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || !ack.Receipt.Acknowledgement.Valid() ||
		ack.Receipt.SPRevision != sp.Progress.Revision || ack.Receipt.IDPRevision != 0 {
		t.Fatal("commit the real OIDC receipt with only its frozen SP source", err)
	}
	if applied, err := admin.ApplyProviderDeletionSessionAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, ""); err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.AcknowledgementCommandID != ack.Command.Binding.CommandID {
		t.Fatal("apply the exact signed two-session receipt through its native provider owner", err)
	}
	page, err := admin.ListProviderDeletionSessionCacheTargets(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheTargetQuery{Limit: 2})
	if err != nil || len(page.Targets) != 2 || page.Next != "" {
		t.Fatal("observe exactly two original native cache targets", err)
	}
	wantSessions := map[identity.CommandID]string{first.Issuance.CommandID: firstSession.SessionID, second.Issuance.CommandID: secondSession.SessionID}
	for _, target := range page.Targets {
		if wantSessions[target.IssuanceCommandID] != target.SessionID || target.RevocationCommandID == "" {
			t.Fatal("cache targets must bind each genuine original issuance and its exact revocation")
		}
	}
	firstCursor := nativeSAMLRetirementIDBytes(t, string(page.Targets[0].IssuanceCommandID))
	secondCursor := nativeSAMLRetirementIDBytes(t, string(page.Targets[1].IssuanceCommandID))
	defer clear(firstCursor)
	defer clear(secondCursor)
	if bytes.Compare(firstCursor, secondCursor) >= 0 {
		t.Fatal("the two original issuance cursors must retain native byte ordering")
	}
	rawCascade := nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID))
	defer clear(rawCascade)
	readAuthority := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$2),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$3),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'revocations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM organization_sessions.session_revocations r WHERE r.tenant_id=$1))`, tenant, profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe the exact provider, consumers and native source authority before partial cache work", err)
		}
		return state
	}
	preserved := readAuthority()
	defer clear(preserved)
	firstKey := nativeProviderDeletionCacheKey{tenant: tenant, session: page.Targets[0].SessionID}
	secondKey := nativeProviderDeletionCacheKey{tenant: tenant, session: page.Targets[1].SessionID}
	operatorKey := nativeProviderDeletionCacheKey{tenant: tenant, session: "session-owner"}
	cache := &nativeProviderDeletionCacheInvalidator{digest: [32]byte{0x84, 0x25}, loseOnCall: 2,
		entries: map[nativeProviderDeletionCacheKey]bool{firstKey: true, secondKey: true, operatorKey: true},
	}
	selectCache := func() *ssopg.ProviderService {
		t.Helper()
		selected, err := reconstruct().WithProviderDeletionSessionCacheInvalidation(cache)
		if err != nil {
			t.Fatal("select the same external cache projection on a reconstructed service", err)
		}
		return selected
	}
	selectCacheClosure := func(base *ssopg.ProviderService, boundary *nativeProviderDeletionCacheInvalidator) *ssopg.ProviderService {
		t.Helper()
		selected, err := base.WithProviderDeletionSessionCacheInvalidation(boundary)
		if err != nil {
			t.Fatal("select the exact cache projection for consumer application", err)
		}
		selected, err = selected.WithProviderDeletionSessionCacheConsumerApplication()
		if err != nil {
			t.Fatal("select the independent cache consumer application", err)
		}
		return selected
	}
	readClosureState := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a),
 'events',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM outbox_messages m))`, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe cache consumer application and native command effects", err)
		}
		return state
	}
	assertClosureRejected := func(service *ssopg.ProviderService, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, want error) {
		t.Helper()
		before := readClosureState()
		calls := append([]nativeProviderDeletionCacheKey(nil), cache.calls...)
		defer clear(before)
		result, err := service.ApplyProviderDeletionSessionCacheAcknowledgement(ctx, provider, cascade, generation, "")
		if !errors.Is(err, want) || !reflect.DeepEqual(result, ssopg.ProviderDeletionSessionCacheConsumerApplicationResult{}) {
			t.Fatal("premature or unauthorized cache application must return no provisional acknowledgement", err)
		}
		after := readClosureState()
		defer clear(after)
		if !bytes.Equal(before, after) || !reflect.DeepEqual(calls, cache.calls) || x.posts.Load() != 2 {
			t.Fatal("rejected cache application changed a consumer, reserved a command or performed external IO")
		}
	}
	assertClosureRejected(selectCacheClosure(reconstruct(), cache), profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, sso.ErrConflict)
	assertNativeProgress := func(progress ssopg.ProviderDeletionSessionCacheProgress, checkpoint identity.CommandResult) {
		t.Helper()
		rawCommand := nativeSAMLRetirementIDBytes(t, string(checkpoint.Binding.CommandID))
		rawCursor := nativeSAMLRetirementIDBytes(t, string(progress.After))
		defer clear(rawCommand)
		defer clear(rawCursor)
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(
 p.revision=$3 AND p.invalidated_count=$4 AND p.after_issuance=$5 AND p.exhausted=$6
 AND p.last_command_id=$7 AND p.projection_digest=$8 AND j.state='committed')
 FROM sso_providers.provider_deletion_session_cache_progress p
 JOIN identity.commands j ON j.command_id=p.last_command_id AND j.tenant_id=$9
 WHERE p.cascade_id=$1 AND p.generation=$2::numeric`, rawCascade, deleted.Cascade.Generation,
			progress.Revision, progress.InvalidatedCount, rawCursor, progress.Exhausted, rawCommand, cache.digest[:], tenant).Scan(&exact); err != nil || !exact {
			t.Fatal("the actual native row must retain this exact committed prefix and original cursor", err)
		}
		retained := readAuthority()
		defer clear(retained)
		if !bytes.Equal(preserved, retained) || x.posts.Load() != 2 || !cache.entries[operatorKey] || len(cache.entries) != 1 {
			t.Fatal("partial cache checkpointing changed provider/session authority, another consumer or the administrator cache entry")
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE SEQUENCE sso_providers.cache_prefix_outbox_failure_attempts;
 CREATE FUNCTION sso_providers.reject_cache_prefix_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF NEW.topic='sso.provider_session_cache.progressed.v1' THEN
   IF NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_cache_progress
     WHERE revision=1 AND invalidated_count=1 AND NOT exhausted) THEN
    RAISE EXCEPTION 'fixture did not reach the original confirmed prefix';
   END IF;
   PERFORM nextval('sso_providers.cache_prefix_outbox_failure_attempts');
   RAISE EXCEPTION 'controlled cache prefix checkpoint outbox rollback';
  END IF;
  RETURN NEW;
 END $$;
 CREATE TRIGGER reject_cache_prefix_outbox BEFORE INSERT ON outbox_messages
 FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_cache_prefix_outbox()`); err != nil {
		t.Fatal("install the disposable failure only at native cache checkpoint publication", err)
	}
	failedCheckpoint, checkpointErr := selectCache().SettleProviderDeletionSessionCacheBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 2})
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_cache_prefix_outbox ON outbox_messages;
 DROP FUNCTION sso_providers.reject_cache_prefix_outbox()`); err != nil {
		t.Fatal("remove the exact disposable failure before any native checkpoint recovery", err)
	}
	assertNoCacheProgress := func() {
		t.Helper()
		var rolledBack bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM sso_providers.provider_deletion_session_cache_progress WHERE cascade_id=$1 AND generation=$2::numeric)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='sso.provider_session_cache.progressed.v1')`,
			rawCascade, deleted.Cascade.Generation).Scan(&rolledBack); err != nil || !rolledBack {
			t.Fatal("an uncommitted native cache checkpoint must retain neither progress nor successful publication", err)
		}
		retained := readAuthority()
		defer clear(retained)
		if !bytes.Equal(preserved, retained) || x.posts.Load() != 2 ||
			!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{firstKey, secondKey}) ||
			!cache.entries[operatorKey] || len(cache.entries) != 1 {
			t.Fatal("checkpoint rollback or recovery changed source authority or repeated an external cache effect")
		}
	}
	var reached bool
	if observeErr := f.pool.Raw().QueryRow(ctx, `SELECT is_called FROM sso_providers.cache_prefix_outbox_failure_attempts`).Scan(&reached); observeErr != nil || !reached || checkpointErr == nil ||
		failedCheckpoint.Checkpoint.Binding.CommandID == "" || failedCheckpoint.Checkpoint.Outcome == identity.CommitOutcomeCommitted ||
		failedCheckpoint.Progress != (ssopg.ProviderDeletionSessionCacheProgress{}) {
		t.Fatal("a late native rollback must retain the original failed checkpoint but not expose provisional first-prefix progress", checkpointErr, observeErr)
	}
	assertNoCacheProgress()
	recovered, err := selectCache().SettleProviderDeletionSessionCacheBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 2, RecoverCheckpoint: failedCheckpoint.Checkpoint.Binding.CommandID})
	var notCommitted identity.NotCommittedError
	if !errors.As(err, &notCommitted) || notCommitted.CommandID != failedCheckpoint.Checkpoint.Binding.CommandID ||
		recovered.Checkpoint.Binding != failedCheckpoint.Checkpoint.Binding || recovered.Checkpoint.Outcome != identity.CommitOutcomeNotCommitted ||
		recovered.Progress != (ssopg.ProviderDeletionSessionCacheProgress{}) {
		t.Fatal("explicit recovery must prove the exact original native checkpoint noncommit without reissuing cache work", err)
	}
	assertNoCacheProgress()
	partial, err := selectCache().SettleProviderDeletionSessionCacheBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 2, FailedCheckpoint: notCommitted.CommandID})
	wantPartial := ssopg.ProviderDeletionSessionCacheProgress{Revision: 1, InvalidatedCount: 1, After: page.Targets[0].IssuanceCommandID}
	if !errors.Is(err, sso.ErrUnavailable) || partial.Progress != wantPartial || partial.UnresolvedIssuance != page.Targets[1].IssuanceCommandID ||
		partial.Checkpoint.Validate() != nil || partial.Checkpoint.Outcome != identity.CommitOutcomeCommitted ||
		partial.Checkpoint.Binding.CommandID == notCommitted.CommandID ||
		!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{firstKey, secondKey}) {
		t.Fatal("the authorized native successor must commit only the original confirmed prefix without repeating either cache effect", err)
	}
	assertNativeProgress(partial.Progress, partial.Checkpoint)
	assertClosureRejected(selectCacheClosure(reconstruct(), cache), profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, sso.ErrConflict)
	settled, err := selectCache().SettleProviderDeletionSessionCacheBatch(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation,
		ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 2, ExpectedRevision: 1})
	wantFinal := ssopg.ProviderDeletionSessionCacheProgress{Revision: 2, InvalidatedCount: 2, After: page.Targets[1].IssuanceCommandID, Exhausted: true}
	if err != nil || settled.Progress != wantFinal || settled.UnresolvedIssuance != "" || settled.Checkpoint.Validate() != nil ||
		settled.Checkpoint.Outcome != identity.CommitOutcomeCommitted || settled.Checkpoint.Binding.CommandID == partial.Checkpoint.Binding.CommandID ||
		!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{firstKey, secondKey, secondKey}) {
		t.Fatal("a reconstructed retry must revisit only the unconfirmed second target and advance the native row to revision two", err)
	}
	assertNativeProgress(settled.Progress, settled.Checkpoint)
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"another-provider", deleted.Cascade.CascadeID, deleted.Cascade.Generation},
		{profile.ProviderID, organization.CascadeID(commandID(t)), deleted.Cascade.Generation},
		{profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation + 1},
	} {
		assertClosureRejected(selectCacheClosure(reconstruct(), cache), scope.provider, scope.cascade, scope.generation, sso.ErrForbidden)
	}
	deniedClosure := selectCacheClosure(selectService(reconstruct(), true), cache)
	assertClosureRejected(deniedClosure, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, sso.ErrForbidden)
	foreignCache := &nativeProviderDeletionCacheInvalidator{digest: [32]byte{0x95}}
	assertClosureRejected(selectCacheClosure(reconstruct(), foreignCache), profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, sso.ErrConflict)
	if len(foreignCache.calls) != 0 {
		t.Fatal("a foreign projection must not perform cache IO during consumer application")
	}
	readClosureAuthority := func() []byte {
		t.Helper()
		var state []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.provider_id=$2),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$3),
 'other_consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$3 AND u.consumer_id<>'identity/session/valkey'),
 'manifest',(SELECT to_jsonb(m) FROM sso_providers.provider_deletion_session_source_manifests m WHERE m.cascade_id=$3),
 'session_progress',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.stream) FROM sso_providers.provider_deletion_session_progress p WHERE p.cascade_id=$3),
 'cache_progress',(SELECT to_jsonb(p) FROM sso_providers.provider_deletion_session_cache_progress p WHERE p.cascade_id=$3),
 'session_receipt',(SELECT to_jsonb(a) FROM organization_sessions.sso_provider_deletion_acknowledgements a WHERE a.tenant_id=$1 AND a.cascade_id=$3),
 'revocation_links',(SELECT jsonb_agg(to_jsonb(l) ORDER BY l.issuance_command_id) FROM sso_providers.provider_deletion_session_revocation_links l WHERE l.cascade_id=$3),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s WHERE s.tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g WHERE g.tenant_id=$1),
 'issuances',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i WHERE i.tenant_id=$1),
 'revocations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM organization_sessions.session_revocations r WHERE r.tenant_id=$1))`, tenant, profile.ProviderID, rawCascade).Scan(&state); err != nil {
			t.Fatal("observe the original checkpoint, session proof and independently pending consumers before cache application", err)
		}
		return state
	}
	closureAuthority := readClosureAuthority()
	defer clear(closureAuthority)
	assertClosureAuthority := func() {
		t.Helper()
		after := readClosureAuthority()
		defer clear(after)
		if !bytes.Equal(closureAuthority, after) || x.posts.Load() != 2 ||
			!reflect.DeepEqual(cache.calls, []nativeProviderDeletionCacheKey{firstKey, secondKey, secondKey}) ||
			!cache.entries[operatorKey] || len(cache.entries) != 1 {
			t.Fatal("cache application changed the original session proof, checkpoint, siblings, sentinel or performed external IO")
		}
	}
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossBase, err := ssopg.NewProviderService(lossPool, x.start.enable.config, f.auth(string(tenant), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose cache application through the native lost-COMMIT-response boundary", err)
	}
	lossBase, err = lossBase.ForOrganization(string(profile.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectCacheClosure(selectService(lossBase, false), cache).ApplyProviderDeletionSessionCacheAcknowledgement(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" ||
		lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Acknowledgement.Valid() {
		t.Fatal("a lost native COMMIT reply must retain only the unknown command without exposing a provisional cache acknowledgement", err)
	}
	assertClosureAuthority()
	result, err := selectCacheClosure(reconstruct(), cache).ApplyProviderDeletionSessionCacheAcknowledgement(ctx,
		profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted ||
		result.Command.Binding != lost.Command.Binding || result.Command.Binding.CommandID != unknown.CommandID ||
		result.Command.Feature == nil || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 ||
		!result.Acknowledgement.Valid() {
		t.Fatal("recover the exact committed native cache application and its authenticated acknowledgement", err)
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal("marshal the committed native cache acknowledgement", err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal("authenticate the native cache acknowledgement with the independently supplied evidence key", err)
	}
	record, original := verified.Record(), ack.Receipt.Acknowledgement.Record()
	if record.CascadeID != original.CascadeID || record.Generation != deleted.Cascade.Generation || record.ConsumerID != "identity/session/valkey" ||
		record.ContractVersion != 1 || record.EventProfile != original.EventProfile || record.EventID != original.EventID ||
		record.EventSchemaMajor != original.EventSchemaMajor || record.EventSchemaMinor != original.EventSchemaMinor ||
		record.CheckpointVersion != wantFinal.Revision || record.MutationVersion != wantFinal.Revision ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" || record.EvidenceKeyVersion != 7 {
		t.Fatal("the authenticated cache acknowledgement must bind only the exact admitted contract, trigger and exhausted checkpoint revision")
	}
	rawOwner := nativeSAMLRetirementIDBytes(t, string(result.Command.Binding.CommandID))
	rawCheckpoint := nativeSAMLRetirementIDBytes(t, string(settled.Checkpoint.Binding.CommandID))
	defer clear(rawOwner)
	defer clear(rawCheckpoint)
	var durableWire []byte
	var applied bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.cache_acknowledgement,
 u.state='applied' AND u.applied_command_id=$4 AND u.contract_version=1
 AND j.state='committed' AND j.tenant_id=$1 AND p.last_command_id=$5
 AND p.revision=2 AND p.invalidated_count=2 AND p.exhausted AND p.projection_digest=$6
 AND p.session_ack_digest=$7 AND p.after_issuance=$8
 AND (SELECT count(*)=7 AND bool_and(v.state='pending') FROM sso_providers.provider_deletion_consumers v
  WHERE v.cascade_id=u.cascade_id AND v.generation=u.generation AND v.consumer_id NOT IN ('identity/session','identity/session/valkey'))
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_consumers u
 JOIN identity.commands j ON j.command_id=u.applied_command_id
 JOIN sso_providers.provider_deletion_session_cache_progress p ON (p.cascade_id,p.generation)=(u.cascade_id,u.generation)
 WHERE u.cascade_id=$2 AND u.generation=$3::numeric AND u.consumer_id='identity/session/valkey'`,
		tenant, rawCascade, deleted.Cascade.Generation, rawOwner, rawCheckpoint, cache.digest[:], original.Digest[:], secondCursor).Scan(&durableWire, &applied); err != nil || !applied || !bytes.Equal(durableWire, wire) {
		t.Fatal("retain the exact signed wire and original committed checkpoint while all seven siblings remain pending", err)
	}
	defer clear(durableWire)
	assertClosureAuthority()
	finalClosure := readClosureState()
	defer clear(finalClosure)
	assertClosureRejected(deniedClosure, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, sso.ErrForbidden)
	for range 2 {
		replayed, err := selectCacheClosure(reconstruct(), cache).ApplyProviderDeletionSessionCacheAcknowledgement(ctx,
			profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(replayed.Command, result.Command) {
			t.Fatal("reconstruction must replay the original committed native cache application command", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) {
			t.Fatal("reconstruction must return the byte-identical original cache acknowledgement", err)
		}
		clear(replayedWire)
		after := readClosureState()
		unchanged := bytes.Equal(finalClosure, after)
		clear(after)
		if !unchanged {
			t.Fatal("cache acknowledgement replay duplicated native command effects or rewrote consumer proof")
		}
		assertClosureAuthority()
	}
}

type nativeProviderDeletionCacheKey struct {
	tenant  identity.TenantID
	session string
}

// This boundary models an idempotent external delete with a lost first reply;
// it deliberately provides no Valkey adapter or interoperability evidence.
type nativeProviderDeletionCacheInvalidator struct {
	digest     [32]byte
	loseReply  bool
	loseOnCall int
	entries    map[nativeProviderDeletionCacheKey]bool
	calls      []nativeProviderDeletionCacheKey
}

func (c *nativeProviderDeletionCacheInvalidator) LifecycleProjectionDigest() ([32]byte, error) {
	return c.digest, nil
}

func (c *nativeProviderDeletionCacheInvalidator) Invalidate(ctx context.Context, tenant identity.TenantID, session string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := nativeProviderDeletionCacheKey{tenant: tenant, session: session}
	c.calls = append(c.calls, key)
	delete(c.entries, key)
	if c.loseReply || len(c.calls) == c.loseOnCall {
		c.loseReply = false
		return sso.ErrUnavailable
	}
	return nil
}
