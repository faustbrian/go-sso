//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionBrowserOrganizationRetirementAndApplication(t *testing.T) {
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	f, ctx, tenant := x.f, x.f.ctx, x.proof.TenantID
	provider := enableRouteFixture(t, x, false)
	installNativeProviderDeletionHistory(t, f, true)
	for _, source := range []migrations.Source{
		organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 880, ValidationVersion: 881, IndexVersion: 882},
		organizationpg.SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 883},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load published organization-owned retained-link retirement history", err)
		}
		for _, step := range history {
			if _, err := f.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install additive organization retirement history", step.Version(), err)
			}
		}
	}
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 884, ValidationVersion: 885})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 886, ValidationVersion: 887})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 888, ValidationVersion: 889})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 890, ValidationVersion: 891})
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=true,deletion_legal_hold_version=2 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		tenant, x.proof.OrganizationID, provider); err != nil {
		t.Fatal("establish the browser provider's actual durable hold", err)
	}
	seedProviderDeletionBrowserOrganizationLinks(t, x, provider)

	const operator = "organization-admin"
	f.seedUser(t, tenant, identity.UserID(operator))
	var organizationVersion string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, x.proof.OrganizationID).Scan(&organizationVersion); err != nil {
		t.Fatal("read current organization authority before adding downstream administrator", err)
	}
	version, err := strconv.ParseUint(organizationVersion, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f.add(t, string(tenant), operator, organization.RoleAdministrator, version)
	csrfKey, err := session.NewCSRFKey(1, []byte("provider-deletion-browser-csrf-key"))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = providerUpdateBrowserCSRF(ctx, f, csrfKey, csrf); err != nil {
		t.Fatal("select deleting owner's current original browser custody", err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	browser := ssopg.ProviderDeletionBrowserConfig{TenantID: tenant, OrganizationID: string(x.proof.OrganizationID), Network: "127.0.0.1",
		Cookie: f.auth(string(tenant), "owner").Bearer, CSRF: csrf, CSRFKeys: []session.CSRFKey{csrfKey},
		Deletion: ssopg.ProviderDeletionConfig{Authorization: nativeDeletePolicy{}, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	request := sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}
	historical := nativeProviderOrganizationHistoricalState(t, f)
	deleted, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(ctx, request)
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("genuine original browser did not admit its pending held deletion", err)
	}
	if nativeProviderOrganizationHistoricalState(t, f) != historical {
		t.Fatal("browser admission changed original membership or retained role provenance")
	}
	cascade := deleted.Cascade
	fixture := nativeProviderOrganizationRetirementFixture{x: x, provider: provider, deleted: deleted}
	fixture.preserved = nativeProviderOrganizationPreservedState(t, fixture)
	assertNativeProviderOrganizationRetirementState(t, fixture, 0, 0, false)
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	var originalWire []byte
	var trigger string
	var triggerSchema uint16
	if err = f.pool.Raw().QueryRow(ctx, `SELECT e.binding,c.trigger_event_id,c.trigger_schema_version
 FROM sso_providers.command_effects e JOIN sso_providers.provider_deletion_cascades c ON c.command_id=e.command_id
 WHERE c.cascade_id=$1 AND c.generation=1`, rawCascade).Scan(&originalWire, &trigger, &triggerSchema); err != nil {
		t.Fatal("observe the browser's actual original deletion and lifecycle trigger", err)
	}
	defer clear(originalWire)
	var original identity.CommandBinding
	if json.Unmarshal(originalWire, &original) != nil || original.UserID != "owner" || original.OperationID != "identity.sso.provider.delete" || original.RecordID != request.ProviderID {
		t.Fatal("pending deletion lost the actual original browser actor and command")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x84, 0x53})
	if err != nil {
		t.Fatal(err)
	}
	signing := ssopg.ProviderDeletionOrganizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}
	selectOperator := func() *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.config, f.auth(string(tenant), operator), "127.0.0.1")
		if err != nil {
			t.Fatal("compose independently authenticated organization operator", err)
		}
		base, err = base.ForOrganization(string(x.proof.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		base = selectProviderDeletionOrganizationRetirement(t, nativeProviderDeletionService(t, base, false))
		base, err = base.WithProviderDeletionOrganizationConsumerApplication(signing)
		if err != nil {
			t.Fatal("select existing native signed organization consumer owner", err)
		}
		return base
	}
	first, err := selectOperator().RetireProviderOrganizationRoleLinks(ctx, provider, cascade.CascadeID, cascade.Generation, 0, "")
	if err != nil || first.Command.Outcome != identity.CommitOutcomeCommitted || first.Command.Binding.UserID != operator || first.Command.Binding.CommandID == original.CommandID || first.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 1, Retired: 64}) {
		t.Fatal("independent organization operator did not retire the browser cascade's first exact native batch", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 64, 1, false)
	terminal, err := selectOperator().RetireProviderOrganizationRoleLinks(ctx, provider, cascade.CascadeID, cascade.Generation, 1, "")
	if err != nil || terminal.Command.Outcome != identity.CommitOutcomeCommitted || terminal.Command.Binding.UserID != operator || terminal.Command.Binding.CommandID == first.Command.Binding.CommandID || terminal.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 2, Retired: 1, Exhausted: true}) {
		t.Fatal("browser cascade did not reach actual exhausted provider-scoped role retirement", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 65, 2, true)
	preserved := providerOrganizationApplicationPreservedState(t, fixture)
	applied, err := selectOperator().ApplyProviderDeletionOrganizationAcknowledgement(ctx, provider, cascade.CascadeID, cascade.Generation, "")
	if err != nil || applied.Command.Validate() != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.Command.Binding.UserID != operator || applied.Command.Binding.CommandID == terminal.Command.Binding.CommandID || !applied.Acknowledgement.Valid() {
		t.Fatal("independent native operator did not apply the browser cascade's terminal organization proof", err)
	}
	wire, err := applied.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		t.Fatal("independently authenticate the actual signed organization receipt", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade.CascadeID) || record.Generation != cascade.Generation || record.ConsumerID != "organization" ||
		record.ContractVersion != 1 || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		record.EventID != trigger || record.EventSchemaMajor != triggerSchema || record.EventSchemaMinor != 0 ||
		record.CheckpointVersion != 2 || record.MutationVersion != 2 || record.Status != identity.LifecycleAcknowledgementApplied || record.LimitationCode != "" || record.EvidenceKeyVersion != 7 {
		t.Fatal("signed organization receipt did not bind the browser's original cascade, trigger, contract and actual terminal batch")
	}
	rawApplied := nativeSAMLRetirementIDBytes(t, string(applied.Command.Binding.CommandID))
	defer clear(rawApplied)
	rawTerminal := nativeSAMLRetirementIDBytes(t, string(terminal.Command.Binding.CommandID))
	defer clear(rawTerminal)
	contract := contracts["organization"].Fingerprint
	assertOrganizationOnly := func() {
		t.Helper()
		if providerOrganizationApplicationPreservedState(t, fixture) != preserved {
			t.Fatal("organization application changed original memberships, independent grants, source history or another consumer")
		}
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND applied_at IS NOT NULL
 AND organization_ack_batch_command_id=$3 AND organization_ack_key_version=7 AND organization_acknowledgement=$4
 AND contract_version=1 AND contract_fingerprint=$5
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='organization')
 AND (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL)
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'organization')
 AND (SELECT state='pending' AND audit_ack_command_id IS NULL AND audit_ack_digest IS NULL
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='audit')
 AND (SELECT state='pending' AND generation=1 AND legal_hold FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider.delete')
 AND (SELECT count(*)=2 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.organization-role-retire')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.apply-organization-ack')
 AND (SELECT count(*)=1 FROM audit.records WHERE tenant_id=$6 AND action='identity.sso.provider-deletion.apply-organization-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_organization.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`,
			rawCascade, rawApplied, rawTerminal, wire, contract[:], tenant).Scan(&exact); err != nil || !exact {
			t.Fatal("browser-to-organization flow duplicated native effects, changed a sibling including audit or claimed whole-cascade completion", err)
		}
	}
	assertOrganizationOnly()
	final := providerOrganizationApplicationMutationState(t, f)
	for range 2 {
		for _, batch := range []ssopg.ProviderDeletionOrganizationRetirementResult{first, terminal} {
			repeated, err := selectOperator().RetireProviderOrganizationRoleLinks(ctx, provider, cascade.CascadeID, cascade.Generation, batch.Batch.Revision-1, "")
			if err != nil || !reflect.DeepEqual(repeated, batch) {
				t.Fatal("organization repeat did not retain the exact original browser-cascade retirement command and batch", err)
			}
		}
		reapplied, err := selectOperator().ApplyProviderDeletionOrganizationAcknowledgement(ctx, provider, cascade.CascadeID, cascade.Generation, "")
		if err != nil || !reflect.DeepEqual(reapplied, applied) {
			t.Fatal("organization repeat did not retain the original signed application and command", err)
		}
		repeatedWire, err := reapplied.Acknowledgement.MarshalBinary()
		unchanged := err == nil && bytes.Equal(wire, repeatedWire)
		clear(repeatedWire)
		if !unchanged {
			t.Fatal("organization repeat replaced the original durable signed receipt")
		}
		replayed, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(ctx, request)
		if err != nil || !reflect.DeepEqual(replayed, deleted) {
			t.Fatal("browser repeat did not retain its original pending admission receipt", err)
		}
		if providerOrganizationApplicationMutationState(t, f) != final {
			t.Fatal("browser or downstream replay changed the original native commands, receipts or lifecycle effects")
		}
		assertOrganizationOnly()
	}
}

func seedProviderDeletionBrowserOrganizationLinks(t *testing.T, x providerEnableFixture, provider sso.ProviderID) {
	t.Helper()
	f := x.f
	args := []any{string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider)}
	// As in the native retirement fixture, project the real live provider before
	// deletion; the source migration deliberately does not backfill providers.
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source(
 tenant_id,organization_id,provider_id,metadata_version,COALESCE(metadata_mapping_version,mapping_version),enabled)
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args...); err != nil {
		t.Fatal("project the actual live browser provider before linking its members", err)
	}
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT $1,'retire-'||lpad(i::text,3,'0'),'active',1 FROM generate_series(1,65) i`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 SELECT tenant_id,$2,user_id,'member','active',1,1 FROM identity.users
 WHERE tenant_id=$1 AND user_id LIKE 'retire-%'`,
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 VALUES($1,$2,'retained-reader','Retained reader',1,'active','[]')`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT tenant_id,organization_id,'retained-reader',user_id,1,version,'active'
 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id='owner'`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,
 provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 SELECT m.tenant_id,m.organization_id,m.user_id,s.provider_id,s.generation,s.mapping_version,m.version,
 now(),now(),CASE WHEN m.user_id='retire-065' THEN ARRAY['retained-reader'] ELSE '{}'::text[] END
 FROM organization.memberships m JOIN organization.provider_role_sources s USING(tenant_id,organization_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND s.provider_id=$3 AND m.user_id LIKE 'retire-%'`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 VALUES($1,$2,'independent-provider',1,1,true)`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,
 provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
 VALUES($1,$2,'retire-065','independent-provider',1,1,1,now(),now(),ARRAY['retained-reader'])`,
	} {
		parameters := args[:1]
		if strings.Contains(statement, "$3") {
			parameters = args
		} else if strings.Contains(statement, "$2") {
			parameters = args[:2]
		}
		if _, err := f.pool.Raw().Exec(f.ctx, statement, parameters...); err != nil {
			t.Fatal("seed original live-source links and independent organization authority", err)
		}
	}
}
