//go:build integration

package postgres_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionBrowserAuditAcknowledgementAndApplication(t *testing.T) {
	x := newProviderEnableFixtureForTenant(t, "org-test-basic", sessionpg.CSRFMigrationSource{Schema: "organization_sessions", Version: 319})
	f, ctx, tenant := x.f, x.f.ctx, x.proof.TenantID
	installNativeProviderDeletionHistory(t, f, true)
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 870, ValidationVersion: 871})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 872, ValidationVersion: 873})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 874, ValidationVersion: 875})

	const auditOperator, applicationOperator = "audit-admin", "sso-admin"
	// Give downstream operators their own genuine sessions and memberships
	// before selecting the deleting owner's original cookie/CSRF profile.
	for _, operator := range []string{auditOperator, applicationOperator} {
		f.seedUser(t, tenant, identity.UserID(operator))
		var versionText string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, x.proof.OrganizationID).Scan(&versionText); err != nil {
			t.Fatal("read current organization authority before adding downstream administrator", err)
		}
		version, err := strconv.ParseUint(versionText, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		f.add(t, string(tenant), operator, organization.RoleAdministrator, version)
	}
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
	request := sso.ProviderDeleteRequest{ProviderID: x.request.ProviderID, ExpectedVersion: 2}
	deleted, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(ctx, request)
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("genuine original browser did not admit its pending deletion", err)
	}
	provider, cascade, generation := sso.ProviderID(request.ProviderID), deleted.Cascade.CascadeID, deleted.Cascade.Generation
	rawCascade, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rawCascade)
	var originalWire []byte
	if err = f.pool.Raw().QueryRow(ctx, `SELECT e.binding FROM sso_providers.command_effects e JOIN sso_providers.provider_deletion_cascades c ON c.command_id=e.command_id WHERE c.cascade_id=$1 AND c.generation=1`, rawCascade).Scan(&originalWire); err != nil {
		t.Fatal("observe the browser's actual original deletion binding", err)
	}
	defer clear(originalWire)
	var original identity.CommandBinding
	if json.Unmarshal(originalWire, &original) != nil || original.UserID != "owner" || original.OperationID != "identity.sso.provider.delete" || original.RecordID != request.ProviderID {
		t.Fatal("pending deletion did not retain the original browser actor and command")
	}
	signingKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x84, 0x29})
	if err != nil {
		t.Fatal(err)
	}
	signing := ssopg.ProviderDeletionAuditAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: signingKey}}
	selectOperator := func(operator string) *ssopg.ProviderService {
		t.Helper()
		base, err := ssopg.NewProviderService(f.pool, x.config, f.auth(string(tenant), operator), "127.0.0.1")
		if err != nil {
			t.Fatal("compose independently authenticated downstream operator", err)
		}
		base, err = base.ForOrganization(string(x.proof.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		base, err = nativeProviderDeletionService(t, base, false).WithProviderDeletionAuditAcknowledgement(signing)
		if err != nil {
			t.Fatal("select the existing signed audit owner", err)
		}
		base, err = base.WithProviderDeletionAuditConsumerApplication()
		if err != nil {
			t.Fatal("select the existing SSO audit consumer application owner", err)
		}
		return base
	}
	ack, err := selectOperator(auditOperator).AcknowledgeProviderDeletionAudit(ctx, provider, cascade, generation, "")
	if err != nil || ack.Command.Outcome != identity.CommitOutcomeCommitted || ack.Command.Binding.UserID != auditOperator || ack.Command.Binding.CommandID == original.CommandID || !ack.Acknowledgement.Valid() {
		t.Fatal("independent audit operator did not commit the original browser deletion receipt", err)
	}
	wire, err := ack.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, signingKey)
	if err != nil {
		t.Fatal("authenticate the actual native audit receipt", err)
	}
	record := verified.Record()
	if record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation || record.ConsumerID != "audit" || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 {
		t.Fatal("signed audit receipt did not bind the browser's original pending generation")
	}
	store, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	retained, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, tenant, auditpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: string(x.proof.OrganizationID), ProviderID: string(provider), CascadeID: identity.CascadeID(cascade), Generation: generation}, signing.Keys)
	if err != nil || retained.CommandID != ack.Command.Binding.CommandID || retained.OriginalCommandID != original.CommandID || retained.Acknowledgement.Record() != record {
		t.Fatal("durable audit owner lost the browser's actual original deletion lineage", err)
	}
	var allPending bool
	if err = f.pool.Raw().QueryRow(ctx, `SELECT count(*)=9 AND bool_and(state='pending' AND applied_command_id IS NULL) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1`, rawCascade).Scan(&allPending); err != nil || !allPending {
		t.Fatal("audit receipt creation prematurely applied a native consumer", err)
	}
	applied, err := selectOperator(applicationOperator).ApplyProviderDeletionAuditAcknowledgement(ctx, provider, cascade, generation, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || applied.Command.Binding.UserID != applicationOperator || applied.Command.Binding.CommandID == ack.Command.Binding.CommandID || applied.AcknowledgementCommandID != ack.Command.Binding.CommandID || applied.AppliedAt.IsZero() {
		t.Fatal("independent SSO operator did not apply exactly the signed audit receipt", err)
	}
	rawAck := nativeSAMLRetirementIDBytes(t, string(ack.Command.Binding.CommandID))
	defer clear(rawAck)
	rawApplied := nativeSAMLRetirementIDBytes(t, string(applied.Command.Binding.CommandID))
	defer clear(rawApplied)
	assertAuditOnly := func() {
		t.Helper()
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='applied' AND applied_command_id=$2 AND audit_ack_command_id=$3 AND audit_ack_digest=$4 AND applied_at=$5 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id='audit')
 AND (SELECT count(*)=8 AND bool_and(state='pending' AND applied_command_id IS NULL AND applied_at IS NULL) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=1 AND consumer_id<>'audit')
 AND (SELECT state='pending' AND generation=1 FROM sso_providers.provider_deletion_cascades WHERE cascade_id=$1)
 AND (SELECT NOT enabled AND metadata_version=3 AND deletion_cascade_id=$1 FROM sso_providers.providers WHERE tenant_id=$6 AND provider_id=$7)
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider.delete')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.audit-ack')
 AND (SELECT count(*)=1 FROM identity.commands WHERE tenant_id=$6 AND state='committed' AND purpose='identity.sso.provider-deletion.apply-audit-ack')
 AND (SELECT count(*)=1 FROM audit.sso_provider_deletion_acknowledgements WHERE tenant_id=$6 AND cascade_id=$1 AND acknowledgement=$8)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_audit.acknowledged.v1')
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_audit.applied.v1')
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`, rawCascade, rawApplied, rawAck, record.Digest[:], applied.AppliedAt, tenant, provider, wire).Scan(&exact); err != nil || !exact {
			t.Fatal("browser-to-audit flow changed another consumer, duplicated native effects or claimed whole-cascade completion", err)
		}
	}
	assertAuditOnly()
	for range 2 {
		repeated, err := selectOperator(auditOperator).AcknowledgeProviderDeletionAudit(ctx, provider, cascade, generation, "")
		if err != nil || repeated.Command.Binding != ack.Command.Binding || repeated.Acknowledgement.Record() != record {
			t.Fatal("audit repeat did not retain the exact original signed browser-deletion receipt", err)
		}
		repeatedWire, err := repeated.Acknowledgement.MarshalBinary()
		unchanged := err == nil && bytes.Equal(wire, repeatedWire)
		clear(repeatedWire)
		if !unchanged {
			t.Fatal("audit repeat replaced the original durable signed receipt")
		}
		reapplied, err := selectOperator(applicationOperator).ApplyProviderDeletionAuditAcknowledgement(ctx, provider, cascade, generation, "")
		if err != nil || !reflect.DeepEqual(reapplied, applied) {
			t.Fatal("SSO repeat did not retain the original audit application command and time", err)
		}
		replayed, err := providerDeletionBrowserService(t, x, browser).ProviderDelete(ctx, request)
		if err != nil || !reflect.DeepEqual(replayed, deleted) {
			t.Fatal("browser repeat did not retain its original pending admission receipt", err)
		}
		assertAuditOnly()
	}
}
