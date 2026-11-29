//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerDeletionOrganizationRetirementProfile interface {
	WithProviderDeletionOrganizationRetirement() (*ssopg.ProviderService, error)
}

type providerDeletionOrganizationRetirer interface {
	RetireProviderOrganizationRoleLinks(context.Context, sso.ProviderID, organization.CascadeID, uint64, uint64, identity.CommandID) (ssopg.ProviderDeletionOrganizationRetirementResult, error)
	ObserveProviderOrganizationRoleRetirement(context.Context, sso.ProviderID, organization.CascadeID, uint64) (ssopg.ProviderDeletionOrganizationProgress, error)
}

func TestNativeProviderDeletionOrganizationRetirementRequiresExplicitSelection(t *testing.T) {
	x, _ := newNativeProviderDeletionFixture(t)
	selectProviderDeletionOrganizationRetirement(t, nativeProviderDeletionService(t, x.base, false))
}

func selectProviderDeletionOrganizationRetirement(t *testing.T, service *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	profile, ok := any(service).(providerDeletionOrganizationRetirementProfile)
	if !ok {
		t.Fatal("native provider deletion has no explicit organization role-link retirement profile")
	}
	selected, err := profile.WithProviderDeletionOrganizationRetirement()
	if err != nil || selected == nil || selected == service {
		t.Fatal("select detached organization retirement without optional session or cache dependencies", err)
	}
	return selected
}

func providerOrganizationRetirer(t *testing.T, service *ssopg.ProviderService) providerDeletionOrganizationRetirer {
	t.Helper()
	retirer, ok := any(service).(providerDeletionOrganizationRetirer)
	if !ok {
		t.Fatal("native provider deletion has no command-owned organization role-link retirement")
	}
	return retirer
}

type nativeProviderOrganizationRetirementFixture struct {
	x         providerEnableFixture
	provider  sso.ProviderID
	deleted   sso.ProviderDeleteResult
	preserved string
}

func newNativeProviderOrganizationRetirementFixture(t *testing.T) nativeProviderOrganizationRetirementFixture {
	t.Helper()
	return newNativeProviderOrganizationRetirementFixtureBeforeDelete(t, nil)
}

func newNativeProviderOrganizationRetirementFixtureBeforeDelete(t *testing.T, beforeDelete func(*providerEnableFixture, sso.ProviderID)) nativeProviderOrganizationRetirementFixture {
	t.Helper()
	x, provider := newNativeProviderDeletionFixture(t)
	f := x.f
	for _, source := range []migrations.Source{
		organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 880, ValidationVersion: 881, IndexVersion: 882},
		organizationpg.SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 883},
	} {
		history, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load published organization-owned retained-link retirement history", err)
		}
		for _, step := range history {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install additive organization retirement history", step.Version(), err)
			}
		}
	}
	args := []any{string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider)}
	// The opt-in source migration deliberately does not backfill providers. Seed
	// the original live source from its real provider, never a deletion outcome.
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source(
 tenant_id,organization_id,provider_id,metadata_version,COALESCE(metadata_mapping_version,mapping_version),enabled)
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args...); err != nil {
		t.Fatal("project the actual live provider before linking its members", err)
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
		var parameters []any
		switch {
		case strings.Contains(statement, "$3"):
			parameters = args
		case strings.Contains(statement, "$2"):
			parameters = args[:2]
		default:
			parameters = args[:1]
		}
		if _, err := f.pool.Raw().Exec(f.ctx, statement, parameters...); err != nil {
			t.Fatal("seed original live-source links and independent organization authority", err)
		}
	}
	if beforeDelete != nil {
		beforeDelete(&x, provider)
	}
	before := nativeProviderOrganizationHistoricalState(t, f)
	deleted, err := nativeProviderDeletionService(t, x.base, false).ProviderDelete(f.ctx, sso.ProviderDeleteRequest{
		ProviderID: string(provider), ExpectedVersion: 3,
	})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit actual held native deletion before retiring organization links", err)
	}
	if after := nativeProviderOrganizationHistoricalState(t, f); after != before {
		t.Fatal("native deletion changed original membership, local role, domain or provider grant provenance")
	}
	fixture := nativeProviderOrganizationRetirementFixture{x: x, provider: provider, deleted: deleted}
	fixture.preserved = nativeProviderOrganizationPreservedState(t, fixture)
	assertNativeProviderOrganizationRetirementState(t, fixture, 0, 0, false)
	return fixture
}

func nativeProviderOrganizationHistoricalState(t *testing.T, f *orgFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,role_id) FROM organization.custom_roles r),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,user_id,role_id) FROM organization.role_bindings b),
 'domains',(SELECT jsonb_agg(to_jsonb(d) ORDER BY tenant_id,organization_id,claim_id) FROM organization.domain_claims d),
 'grants',(SELECT jsonb_agg(to_jsonb(g)-'retired_deletion_cascade_id' ORDER BY tenant_id,organization_id,user_id,provider_id)
 FROM organization.provider_role_grants g))::text`).Scan(&state); err != nil {
		t.Fatal("observe historical organization authority and every original grant field", err)
	}
	return state
}

func nativeProviderOrganizationPreservedState(t *testing.T, fixture nativeProviderOrganizationRetirementFixture) string {
	t.Helper()
	f := fixture.x.f
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM sso_providers.providers p),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM sso_providers.provider_deletion_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,consumer_id) FROM sso_providers.provider_deletion_consumers c),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'independent_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id)
 FROM organization.provider_role_grants g WHERE provider_id<>$1),
 'terminal_events',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text`, string(fixture.provider)).Scan(&state); err != nil {
		t.Fatal("observe pending deletion and independent retained source authority", err)
	}
	return state + nativeProviderOrganizationHistoricalState(t, f)
}

func assertNativeProviderOrganizationRetirementState(t *testing.T, fixture nativeProviderOrganizationRetirementFixture, retired int, revision uint64, exhausted bool) {
	t.Helper()
	x, f := fixture.x, fixture.x.f
	var count int
	var fenced bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.provider_role_grants g WHERE g.tenant_id=p.tenant_id
 AND g.organization_id=p.organization_id AND g.provider_id=p.provider_id AND g.retired_deletion_cascade_id=c.cascade_id),
 NOT p.enabled AND p.metadata_version=4 AND p.deletion_legal_hold AND c.legal_hold
 AND c.state='pending' AND c.generation=1 AND s.generation=4 AND s.mapping_version=1
 AND NOT s.active AND s.deletion_cascade_id=c.cascade_id
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u
 WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 JOIN organization.provider_role_sources s ON s.tenant_id=p.tenant_id
 AND s.organization_id=p.organization_id AND s.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
		string(x.proof.TenantID), string(x.proof.OrganizationID), string(fixture.provider)).Scan(&count, &fenced); err != nil || count != retired || !fenced {
		t.Fatal("exact old links, permanent native source tombstone, hold and pending consumers must remain scoped", count, retired, err)
	}
	if revision == 0 {
		var checkpoints int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.provider_role_retirements`).Scan(&checkpoints); err != nil || checkpoints != 0 {
			t.Fatal("a rejected operation must not create organization progress", err)
		}
	} else {
		var storedRevision string
		var storedExhausted, exactScope bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT revision::text,exhausted,
 cascade_id=decode(translate($4,'-_','+/')||'==','base64') AND cascade_generation=1 AND source_generation=4
 AND mapping_version=1 AND after_user_id=$5
 FROM organization.provider_role_retirements WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
			string(x.proof.TenantID), string(x.proof.OrganizationID), string(fixture.provider), string(fixture.deleted.Cascade.CascadeID),
			map[uint64]string{1: "retire-064", 2: "retire-065"}[revision]).Scan(&storedRevision, &storedExhausted, &exactScope); err != nil || storedRevision != strconv.FormatUint(revision, 10) || storedExhausted != exhausted || !exactScope {
			t.Fatal("native checkpoint must bind the exact source, admitted cascade and ordered cursor", err)
		}
	}
	if state := nativeProviderOrganizationPreservedState(t, fixture); state != fixture.preserved {
		t.Fatal("retirement changed original provenance, independent role authority, domain claims or pending deletion state")
	}
}

func reconstructProviderOrganizationRetirement(t *testing.T, x providerEnableFixture, deny bool) providerDeletionOrganizationRetirer {
	t.Helper()
	base, err := ssopg.NewProviderService(x.f.pool, x.config, x.f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("reconstruct native provider authority for the actual deletion operator", err)
	}
	base, err = base.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal("bind fresh service to the original owning organization", err)
	}
	return providerOrganizationRetirer(t, selectProviderDeletionOrganizationRetirement(t, nativeProviderDeletionService(t, base, deny)))
}

func TestNativeProviderDeletionOrganizationRetirementPreservesHeldLinksAndScopes(t *testing.T) {
	fixture := newNativeProviderOrganizationRetirementFixture(t)
	f, cascade := fixture.x.f, fixture.deleted.Cascade
	service := reconstructProviderOrganizationRetirement(t, fixture.x, false)
	checkProgress := func(want ssopg.ProviderDeletionOrganizationProgress) {
		t.Helper()
		got, err := service.ObserveProviderOrganizationRoleRetirement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation)
		if err != nil || got != want {
			t.Fatal("observe the current organization checkpoint independently of a command receipt", got, err)
		}
	}
	checkProgress(ssopg.ProviderDeletionOrganizationProgress{})
	for _, scope := range []struct {
		provider   sso.ProviderID
		cascade    organization.CascadeID
		generation uint64
	}{
		{"independent-provider", cascade.CascadeID, cascade.Generation},
		{fixture.provider, organization.CascadeID(commandID(t)), cascade.Generation},
		{fixture.provider, cascade.CascadeID, cascade.Generation + 1},
	} {
		out, err := service.RetireProviderOrganizationRoleLinks(f.ctx, scope.provider, scope.cascade, scope.generation, 0, "")
		if !errors.Is(err, sso.ErrForbidden) || out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
			t.Fatal("foreign provider, cascade or generation must fail closed without a batch", err)
		}
	}
	denied := reconstructProviderOrganizationRetirement(t, fixture.x, true)
	if out, err := denied.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, ""); !errors.Is(err, sso.ErrForbidden) || out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
		t.Fatal("current deletion permission must gate retirement rather than trust held scope", err)
	}
	if out, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 99, ""); !errors.Is(err, sso.ErrConflict) || out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
		t.Fatal("a noncurrent organization revision must not advance or expose provisional progress", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 0, 0, false)

	type attempt struct {
		out ssopg.ProviderDeletionOrganizationRetirementResult
		err error
	}
	responses := make(chan attempt, 2)
	for range 2 {
		go func() {
			out, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
			responses <- attempt{out: out, err: err}
		}()
	}
	for range 2 {
		response := <-responses
		if response.err != nil && response.out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
			t.Fatal("a concurrent unresolved command exposed provisional role retirement", response.err)
		}
	}
	first, err := reconstructProviderOrganizationRetirement(t, fixture.x, false).RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
	if err != nil || first.Command.Validate() != nil || first.Command.Outcome != identity.CommitOutcomeCommitted || first.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 1, Retired: 64}) {
		t.Fatal("concurrent exact requests must recover one committed bounded first batch", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 64, 1, false)
	checkProgress(ssopg.ProviderDeletionOrganizationProgress{Revision: 1})
	second, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 1, "")
	if err != nil || second.Command.Outcome != identity.CommitOutcomeCommitted || second.Command.Binding.CommandID == first.Command.Binding.CommandID || second.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 2, Retired: 1, Exhausted: true}) {
		t.Fatal("the next native command must retire only the remaining original nonempty link", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 65, 2, true)
	checkProgress(ssopg.ProviderDeletionOrganizationProgress{Revision: 2, Exhausted: true})
	for _, original := range []ssopg.ProviderDeletionOrganizationRetirementResult{first, second} {
		replay, err := reconstructProviderOrganizationRetirement(t, fixture.x, false).RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, original.Batch.Revision-1, "")
		if err != nil || !reflect.DeepEqual(replay, original) {
			t.Fatal("each original exact reply must survive later checkpoint progress and process reconstruction", err)
		}
	}
	if out, err := denied.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, ""); !errors.Is(err, sso.ErrForbidden) || out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
		t.Fatal("current authorization must also gate committed original-batch disclosure", err)
	}
	if progress, err := denied.ObserveProviderOrganizationRoleRetirement(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation); !errors.Is(err, sso.ErrForbidden) || progress != (ssopg.ProviderDeletionOrganizationProgress{}) {
		t.Fatal("current authorization must also gate latest-checkpoint disclosure", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 65, 2, true)
}

func TestNativeProviderDeletionOrganizationRetirementLostCommitRecoversOriginalAfterLaterBatch(t *testing.T) {
	fixture := newNativeProviderOrganizationRetirementFixture(t)
	x, f, cascade := fixture.x, fixture.x.f, fixture.deleted.Cascade
	pool, fault := providerLossPool(t, f, "UPDATE organization.provider_role_grants SET retired_deletion_cascade_id")
	base, err := ssopg.NewProviderService(pool, x.config, f.auth(string(x.proof.TenantID), "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal("compose real lost-COMMIT transport for organization retirement", err)
	}
	base, err = base.ForOrganization(string(x.proof.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	lossy := providerOrganizationRetirer(t, selectProviderDeletionOrganizationRetirement(t, nativeProviderDeletionService(t, base, false)))
	unknown, err := lossy.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
	var lost identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &lost) || lost.CommandID == "" || unknown.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
		t.Fatal("lost actual COMMIT acknowledgement must expose neither provisional count nor exhaustion", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 64, 1, false)
	service := reconstructProviderOrganizationRetirement(t, x, false)
	first, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
	if err != nil || first.Command.Outcome != identity.CommitOutcomeCommitted || first.Command.Binding.CommandID != lost.CommandID || first.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 1, Retired: 64}) {
		t.Fatal("recover the actual original batch before resuming, without inferring noncommit from progress", err)
	}
	if out, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, lost.CommandID); err == nil || out.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{}) {
		t.Fatal("a committed unknown command must not become a failed-command retry anchor", err)
	}
	second, err := service.RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 1, "")
	if err != nil || second.Batch != (organizationpg.SSOProviderDeletionRoleRetirementResult{Revision: 2, Retired: 1, Exhausted: true}) {
		t.Fatal("resume only after original command custody is resolved", err)
	}
	firstAgain, err := reconstructProviderOrganizationRetirement(t, x, false).RetireProviderOrganizationRoleLinks(f.ctx, fixture.provider, cascade.CascadeID, cascade.Generation, 0, "")
	if err != nil || !reflect.DeepEqual(firstAgain, first) {
		t.Fatal("later exhaustion must not overwrite the original 64-link committed reply", err)
	}
	assertNativeProviderOrganizationRetirementState(t, fixture, 65, 2, true)
}
