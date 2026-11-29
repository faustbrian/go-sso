//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func newNativeSCIMOrganizationConsumerFixture(t *testing.T) nativeSCIMRetirementFixture {
	t.Helper()
	team := newNativeSCIMDirectoryTeamFixture(t)
	x, f := team.x, team.x.f
	steps, err := (organizationpg.DirectoryMembershipMigrationSource{Version: 901}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install retained organization membership provenance", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 VALUES($1,$2,'member',1,$3,$4,'retained-resource',1,true),
 ($1,$2,'member',1,$3,$5,'historical-resource',2,false),
 ($1,$2,'member',1,'independent-provider',$6,'foreign-resource',3,true)`,
		string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider), string(scimRetirementConnection), string(scimRetirementSibling), string(scimRetirementForeign)); err != nil {
		t.Fatal("retain selected active, historical and independent directory contributions before guard installation", err)
	}
	installNativeSCIMSettlement(t, x)
	for _, source := range []migrations.Source{
		ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 897, ValidationVersion: 898},
		organizationpg.SSOProviderDirectoryInventoryMigrationSource{MembershipGuardVersion: 902, TeamGuardVersion: 903, MembershipIndexVersion: 904, TeamIndexVersion: 905},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install real protected directory inventory and validated signer schema", err)
			}
		}
	}
	return x
}

func nativeSCIMOrganizationConsumerPreserved(t *testing.T, x nativeSCIMRetirementFixture) string {
	t.Helper()
	var snapshot string
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c WHERE consumer_id<>'scim/organization'),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'teams',(SELECT jsonb_agg(to_jsonb(t) ORDER BY tenant_id,organization_id,team_id) FROM organization.teams t),
 'team_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) FROM organization.directory_team_grants g),
 'membership_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants g),
 'team_roles',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id) FROM organization.directory_team_role_grants g),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM organization_sessions.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM organization_sessions.families f),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`).Scan(&snapshot); err != nil {
		t.Fatal("observe preserved directory, identity, SCIM, legal hold and sibling consumer authority", err)
	}
	return snapshot
}

func nativeSCIMOrganizationConsumerKey(t *testing.T) identity.LifecycleAcknowledgementEvidenceKey {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x78, 0x94})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func selectNativeSCIMOrganizationConsumer(t *testing.T, base *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	selected, err := base.WithProviderDeletionSCIMOrganizationConsumerApplication(ssopg.ProviderDeletionSCIMAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: nativeSCIMOrganizationConsumerKey(t)},
	})
	if err != nil || selected == nil || selected == base {
		t.Fatal("select a detached native-only directory acknowledgement profile", err)
	}
	return selected
}

func retireNativeSCIMOrganizationPrefix(t *testing.T, x nativeSCIMRetirementFixture, teams bool) {
	t.Helper()
	query := `UPDATE organization.directory_membership_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active`
	if teams {
		query = `UPDATE organization.directory_team_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active`
	}
	changed, err := x.f.pool.Raw().Exec(x.f.ctx, query, string(scimRetirementTenant), string(scimRetirementOrg), string(x.provider))
	if err != nil || changed.RowsAffected() == 0 {
		t.Fatal("represent exact retained retirements through the installed native guard", err)
	}
}

func assertNativeSCIMOrganizationConsumerPending(t *testing.T, x nativeSCIMRetirementFixture) {
	t.Helper()
	var pending bool
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*)=9 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL AND scim_acknowledgement IS NULL AND scim_ack_key_version IS NULL)
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1`, nativeSAMLRetirementIDBytes(t, string(x.cascade.CascadeID))).Scan(&pending); err != nil || !pending {
		t.Fatal("refused directory settlement changed a consumer or retained provisional proof", err)
	}
}

func TestNativeProviderDeletionSCIMOrganizationConsumerApplication(t *testing.T) {
	x := newNativeSCIMOrganizationConsumerFixture(t)
	f, c := x.f, x.cascade
	base := nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, false)
	service := selectNativeSCIMOrganizationConsumer(t, base)
	denied := selectNativeSCIMOrganizationConsumer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", true, false))
	var failed identity.CommandID
	assertRejected := func(owner *ssopg.ProviderService, provider sso.ProviderID, cascade organization.CascadeID, generation uint64, want error) {
		t.Helper()
		before := nativeSCIMOrganizationConsumerPreserved(t, x)
		predecessor := identity.CommandID("")
		originalScope := owner == service && provider == x.provider && cascade == c.CascadeID && generation == c.Generation
		if originalScope {
			predecessor = failed
		}
		out, err := owner.ApplyProviderDeletionSCIMOrganizationAcknowledgement(f.ctx, provider, cascade, generation, predecessor)
		if !errors.Is(err, want) || out.Acknowledgement.Valid() || out.Command.Outcome == identity.CommitOutcomeCommitted ||
			out.Command.Feature != nil && (out.Command.Feature.BeforeVersion != 0 || out.Command.Feature.AfterVersion != 0) {
			t.Fatal("unselected, denied, foreign or incomplete scope disclosed directory proof", err)
		}
		if nativeSCIMOrganizationConsumerPreserved(t, x) != before {
			t.Fatal("rejected directory application changed independent authority")
		}
		if originalScope && out.Command.Binding.CommandID != "" {
			if out.Command.Validate() != nil || out.Command.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("a rejected native attempt must prove noncommit before its successor is selected")
			}
			failed = out.Command.Binding.CommandID
		}
		assertNativeSCIMOrganizationConsumerPending(t, x)
	}
	assertRejected(base, x.provider, c.CascadeID, c.Generation, sso.ErrForbidden)
	assertRejected(denied, x.provider, c.CascadeID, c.Generation, sso.ErrForbidden)
	assertRejected(service, x.provider, c.CascadeID, c.Generation+1, sso.ErrForbidden)
	assertRejected(service, "independent-provider", c.CascadeID, c.Generation, sso.ErrForbidden)
	assertRejected(service, x.provider, organization.CascadeID(commandID(t)), c.Generation, sso.ErrForbidden)
	assertRejected(service, x.provider, c.CascadeID, c.Generation, sso.ErrConflict)
	retireNativeSCIMOrganizationPrefix(t, x, true)
	assertRejected(service, x.provider, c.CascadeID, c.Generation, sso.ErrConflict)
	retireNativeSCIMOrganizationPrefix(t, x, false)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.directory_membership_grants DISABLE TRIGGER organization_directory_membership_provider_inventory_guard`); err != nil {
		t.Fatal(err)
	}
	assertRejected(service, x.provider, c.CascadeID, c.Generation, sso.ErrUnavailable)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.directory_membership_grants ENABLE TRIGGER organization_directory_membership_provider_inventory_guard`); err != nil {
		t.Fatal(err)
	}
	preserved := nativeSCIMOrganizationConsumerPreserved(t, x)
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossy := selectNativeSCIMOrganizationConsumer(t, nativeSCIMRetirementAdmin(t, x, lossPool, "owner", false, false))
	lost, err := lossy.ApplyProviderDeletionSCIMOrganizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, failed)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || unknown.CommandID == "" || lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Command.Binding.CommandID != unknown.CommandID || lost.Acknowledgement.Valid() {
		t.Fatal("actual lost COMMIT disclosed provisional directory acknowledgement or lost original recovery identity", err)
	}
	reconstructed := selectNativeSCIMOrganizationConsumer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, false))
	result, err := reconstructed.ApplyProviderDeletionSCIMOrganizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, failed)
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Binding != lost.Command.Binding || result.Command.Feature == nil || result.Command.Feature.BeforeVersion != 0 || result.Command.Feature.AfterVersion != 1 || !result.Acknowledgement.Valid() {
		t.Fatal("fresh public adapter did not recover the original committed directory application", err)
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, nativeSCIMOrganizationConsumerKey(t))
	if err != nil {
		t.Fatal("authenticate actual canonical wire emitted by the public native owner", err)
	}
	var event string
	var eventSchema, contractVersion uint32
	var retainedWire, fingerprint []byte
	var appliedAt time.Time
	var exact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.trigger_event_id,c.trigger_schema_version,u.contract_version,u.contract_fingerprint,u.scim_acknowledgement,u.applied_at,
 u.state='applied' AND u.applied_command_id=$2 AND u.scim_ack_key_version=7
 AND u.session_ack_command_id IS NULL AND u.cache_acknowledgement IS NULL AND u.audit_ack_command_id IS NULL
 AND u.organization_acknowledgement IS NULL AND u.authorization_acknowledgement IS NULL
 AND (SELECT count(*)=8 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND consumer_id<>'scim/organization')
 FROM sso_providers.provider_deletion_consumers u JOIN sso_providers.provider_deletion_cascades c USING(cascade_id,generation)
 WHERE u.cascade_id=$1 AND u.generation=1 AND u.consumer_id='scim/organization'`, nativeSAMLRetirementIDBytes(t, string(c.CascadeID)), nativeSAMLRetirementIDBytes(t, string(unknown.CommandID))).Scan(&event, &eventSchema, &contractVersion, &fingerprint, &retainedWire, &appliedAt, &exact); err != nil || !exact || !bytes.Equal(retainedWire, wire) {
		t.Fatal("native application did not retain only its exact consumer's canonical proof", err)
	}
	wantFingerprint := sha256.Sum256([]byte("fixture-contract-scim/organization"))
	record := verified.Record()
	if contractVersion != 1 || !bytes.Equal(fingerprint, wantFingerprint[:]) || record.ContractVersion != contractVersion || record.ConsumerID != "scim/organization" || record.CascadeID != identity.CascadeID(c.CascadeID) || record.Generation != c.Generation || record.EventID != event || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventSchemaMajor != uint16(eventSchema) || record.EventSchemaMinor != 0 || record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" || record.EvidenceKeyVersion != 7 || record.OccurredAtMicroseconds != appliedAt.UnixMicro() {
		t.Fatal("signed proof changed the original deletion event, frozen consumer contract, exact scope or 1/1 application versions")
	}
	for range 2 {
		replay, err := selectNativeSCIMOrganizationConsumer(t, nativeSCIMRetirementAdmin(t, x, f.pool, "owner", false, false)).ApplyProviderDeletionSCIMOrganizationAcknowledgement(f.ctx, x.provider, c.CascadeID, c.Generation, failed)
		replayed, wireErr := replay.Acknowledgement.MarshalBinary()
		if err != nil || wireErr != nil || !reflect.DeepEqual(replay, result) || !bytes.Equal(replayed, wire) {
			t.Fatal("reconstructed replay changed the original command or signed wire", err, wireErr)
		}
	}
	if nativeSCIMOrganizationConsumerPreserved(t, x) != preserved {
		t.Fatal("directory application or replay changed retained history, another consumer, SCIM, membership or session authority")
	}
	var commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider-deletion.apply-scim-organization-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider-deletion.apply-scim-organization-ack' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_scim_organization.applied.v1')`, string(scimRetirementTenant)).Scan(&commands, &audits, &events); err != nil || commands != 1 || audits != 1 || events != 1 {
		t.Fatal("lost-COMMIT recovery or replay duplicated the native command, audit or lifecycle event", err)
	}
}

func TestNativeProviderDeletionSCIMOrganizationConsumerPendingTeamBlocksAfterMembershipRetirement(t *testing.T) {
	x := newNativeSCIMOrganizationConsumerFixture(t)
	retireNativeSCIMOrganizationPrefix(t, x, false)
	before := nativeSCIMOrganizationConsumerPreserved(t, x)
	service := selectNativeSCIMOrganizationConsumer(t, nativeSCIMRetirementAdmin(t, x, x.f.pool, "owner", false, false))
	result, err := service.ApplyProviderDeletionSCIMOrganizationAcknowledgement(x.f.ctx, x.provider, x.cascade.CascadeID, x.cascade.Generation, "")
	if !errors.Is(err, sso.ErrConflict) || result.Acknowledgement.Valid() || result.Command.Validate() != nil ||
		result.Command.Outcome != identity.CommitOutcomeNotCommitted || result.Command.Feature == nil || result.Command.Feature.AfterVersion != 0 {
		t.Fatal("active selected team work must block acknowledgement even with no active membership work", err)
	}
	assertNativeSCIMOrganizationConsumerPending(t, x)
	if nativeSCIMOrganizationConsumerPreserved(t, x) != before {
		t.Fatal("pending team check changed directory or sibling authority")
	}
}
