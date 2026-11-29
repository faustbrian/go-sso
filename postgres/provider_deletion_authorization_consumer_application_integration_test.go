//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderDeletionAuthorizationConsumerApplication(t *testing.T) {
	fixture := newNativeProviderOrganizationRetirementFixture(t)
	x, f, cascade := fixture.x, fixture.x.f, fixture.deleted.Cascade
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 884, ValidationVersion: 885})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 886, ValidationVersion: 887})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 888, ValidationVersion: 889})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 890, ValidationVersion: 891})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 892, ValidationVersion: 893})
	installSAMLIDPStorage(t, f, ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 894, ValidationVersion: 895})
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x84, 0x53})
	if err != nil {
		t.Fatal(err)
	}
	orgConfig := ssopg.ProviderDeletionOrganizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}
	config := ssopg.ProviderDeletionAuthorizationAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}
	selectService := func(base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
		t.Helper()
		service := nativeProviderDeletionService(t, base, deny)
		service, err = service.WithProviderDeletionOrganizationConsumerApplication(orgConfig)
		if err != nil {
			t.Fatal(err)
		}
		service, err = service.WithProviderDeletionAuthorizationConsumerApplication(config)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	service, denied := selectService(x.service, false), selectService(x.service, true)
	assertRejected := func(owner *ssopg.ProviderService, provider sso.ProviderID, id organization.CascadeID, generation uint64, want error) {
		t.Helper()
		before := providerOrganizationApplicationMutationState(t, f)
		out, err := owner.ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, provider, id, generation, "")
		if !errors.Is(err, want) || !reflect.DeepEqual(out, ssopg.ProviderDeletionAuthorizationConsumerApplicationResult{}) {
			t.Fatal("deny without application or provisional receipt", err)
		}
		if after := providerOrganizationApplicationMutationState(t, f); before != after {
			t.Fatal("rejection mutated native state")
		}
	}
	assertRejected(denied, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrForbidden)
	assertRejected(service, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrConflict)
	retirer := reconstructProviderOrganizationRetirement(t, x, false)
	for revision := uint64(0); revision < 2; revision++ {
		if _, err := retirer.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, revision, ""); err != nil {
			t.Fatal(err)
		}
	}
	assertRejected(service, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrConflict)
	org, err := service.ApplyProviderDeletionOrganizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
	if err != nil || !org.Acknowledgement.Valid() {
		t.Fatal("exact organization application is required", err)
	}
	wrongKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0xff, 0x91})
	if err != nil {
		t.Fatal(err)
	}
	unverified, err := service.WithProviderDeletionOrganizationConsumerApplication(ssopg.ProviderDeletionOrganizationAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: wrongKey}})
	if err != nil {
		t.Fatal(err)
	}
	assertRejected(unverified, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrUnavailable)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE sso_providers.provider_deletion_consumers DISABLE TRIGGER provider_deletion_consumers_session_application_guard`); err != nil {
		t.Fatal(err)
	}
	assertRejected(service, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrUnavailable)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE sso_providers.provider_deletion_consumers ENABLE TRIGGER provider_deletion_consumers_session_application_guard`); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"independent-provider", cascade.CascadeID, cascade.Generation},
		{fixture.provider, organization.CascadeID(commandID(t)), cascade.Generation},
		{fixture.provider, cascade.CascadeID, cascade.Generation + 1},
	} {
		assertRejected(service, scope.provider, scope.cascade, scope.generation, sso.ErrForbidden)
	}
	var preserved string
	readPreserved := func() string {
		t.Helper()
		var out string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p)) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c)) FROM sso_providers.provider_deletion_cascades c),
 'siblings',(SELECT jsonb_agg(to_jsonb(u) ORDER BY consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE consumer_id<>'authorization'),
 'sources',(SELECT jsonb_agg(to_jsonb(s)) FROM organization.provider_role_sources s),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o)) FROM organization.organizations o))::text`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	preserved = readPreserved()
	lossPool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_deletion_consumers")
	lossBase, err := ssopg.NewProviderService(lossPool, x.config, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	lossBase, err = lossBase.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lost, err := selectService(lossBase, false).ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || lost.Command.Outcome != identity.CommitOutcomeUnknown || lost.Acknowledgement.Valid() {
		t.Fatal("lost real COMMIT must not disclose provisional proof", err)
	}
	result, err := service.ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
	if err != nil || result.Command.Validate() != nil || result.Command.Outcome != identity.CommitOutcomeCommitted || result.Command.Binding != lost.Command.Binding || !result.Acknowledgement.Valid() {
		t.Fatal("recover the original committed authorization application", err)
	}
	record := result.Acknowledgement.Record()
	orgRecord := org.Acknowledgement.Record()
	if record.ConsumerID != "authorization" || record.CascadeID != orgRecord.CascadeID || record.Generation != orgRecord.Generation || record.EventID != orgRecord.EventID || record.CheckpointVersion != 2 || record.MutationVersion != 2 || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("authorization acknowledgement must bind exact applied organization proof")
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.ParseLifecycleAcknowledgementV1(wire, key); err != nil {
		t.Fatal(err)
	}
	final := providerOrganizationApplicationMutationState(t, f)
	for range 2 {
		replay, err := service.ApplyProviderDeletionAuthorizationAcknowledgement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, "")
		replayed, _ := replay.Acknowledgement.MarshalBinary()
		if err != nil || !reflect.DeepEqual(replay, result) || !bytes.Equal(replayed, wire) {
			t.Fatal("replay changed original command or signed proof", err)
		}
		assertRejected(denied, fixture.provider, cascade.CascadeID, cascade.Generation, sso.ErrForbidden)
		if providerOrganizationApplicationMutationState(t, f) != final || readPreserved() != preserved {
			t.Fatal("replay or authorization closure changed other authorities")
		}
	}
	var exact bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*)=1 FROM identity.commands WHERE purpose='identity.sso.provider-deletion.apply-authorization-ack' AND state='committed')
 AND (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.provider-deletion.apply-authorization-ack' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.provider_authorization.applied.v1')
 AND (SELECT count(*)=7 AND bool_and(state='pending') FROM sso_providers.provider_deletion_consumers WHERE consumer_id NOT IN ('authorization','organization'))
 AND (SELECT bool_and(state='pending' AND legal_hold) FROM sso_providers.provider_deletion_cascades)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')`).Scan(&exact); err != nil || !exact {
		t.Fatal("one authorization effect must leave provider and other consumers alone", err)
	}
}
