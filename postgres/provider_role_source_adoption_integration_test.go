//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type sourceAdoptionPolicy struct{ deny bool }

func (p sourceAdoptionPolicy) ObserveProviderUpdateAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	decision, err := (fixturePolicy{}).Decide(ctx, dc)
	if p.deny {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: dc.Clone(), Decision: decision, ActorAuthorizationVersion: epoch, ValidUntil: dc.Request.Environment.Time.Add(time.Minute)}, err
}

func sourceAdoptionRequest(t *testing.T, provider, key string) ssopg.ProviderRoleSourceAdoptionRequest {
	t.Helper()
	idempotency, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderRoleSourceAdoptionRequest{ProviderID: provider, ExpectedVersion: 3, MappingVersion: 1, IdempotencyKey: idempotency}
}

func TestNativeProviderRoleSourceAdoptionPreservesServingStateAndReplays(t *testing.T) {
	x, provider := newNativeProviderDeletionFixture(t)
	f := x.f
	router := newProviderRouter(t, x, 4)
	assertRoute(t, x, router, x.proof.Domain, provider, provider, nil)
	state := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'provider',to_jsonb(p),'organization',to_jsonb(o),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY provider_id) FROM sso_providers.credentials c),
 'proofs',(SELECT jsonb_agg(to_jsonb(d) ORDER BY claim_id) FROM organization.domain_claims d))::text
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`,
			string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider)).Scan(&snapshot); err != nil {
			t.Fatal("observe original serving state", err)
		}
		return snapshot
	}
	before := state()
	service, err := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	request := sourceAdoptionRequest(t, string(provider), "adopt-installed-provider")
	result, err := service.Adopt(f.ctx, request)
	if err != nil || !result.Adopted || result.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("adopt existing enabled provider without disabling it", err)
	}
	if result.Completion.Feature == nil || result.Completion.Feature.BeforeVersion != 0 || result.Completion.Feature.AfterVersion != 3 || result.Completion.Feature.Operation.VersionPolicy != identity.FeatureVersionSnapshotImport {
		t.Fatal("adoption receipt did not name the absent-local source import")
	}
	if state() != before {
		t.Fatal("adoption modified provider, credentials, domain proof or organization epochs")
	}
	assertRoute(t, x, router, x.proof.Domain, provider, provider, nil)
	var generation, mapping string
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT generation::text,mapping_version::text,active
 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider)).Scan(&generation, &mapping, &active); err != nil || generation != "3" || mapping != "1" || !active {
		t.Fatal("adoption did not project the exact current provider authority", err)
	}
	for range 2 {
		fresh, err := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{})
		if err != nil {
			t.Fatal(err)
		}
		replay, err := fresh.Adopt(f.ctx, request)
		if err != nil || !replay.Adopted || replay.Completion.Binding != result.Completion.Binding || replay.Completion.AuditEventID != result.Completion.AuditEventID {
			t.Fatal("same keyed intent did not recover its original receipt", err)
		}
	}
	exact := sourceAdoptionRequest(t, string(provider), "adopt-already-exact-source")
	if got, err := service.Adopt(f.ctx, exact); !errors.Is(err, sso.ErrConflict) || got.Adopted || got.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("new request fabricated an adoption of an existing source", err)
	}
	conflict := request
	conflict.MappingVersion++
	if got, err := service.Adopt(f.ctx, conflict); !errors.Is(err, sso.ErrConflict) || got.Adopted {
		t.Fatal("changed mapping recovered another keyed intent", err)
	}
	denied, _ := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{deny: true})
	if got, err := denied.Adopt(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || got.Adopted || got.Completion.Binding.CommandID != "" {
		t.Fatal("denied replay disclosed committed adoption", err)
	}
	if state() != before {
		t.Fatal("exact/replayed adoption changed existing serving state")
	}
	var audits, events int
	var payload []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1 AND subject_type='sso_provider_role_source'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_role_source_adopted.v1'),
 (SELECT payload FROM outbox_messages WHERE topic='sso.provider_role_source_adopted.v1')`).Scan(&audits, &events, &payload); err != nil || audits != 1 || events != 1 {
		t.Fatal("replay or new-key conflict duplicated an adoption effect", err)
	}
	var event struct {
		SubjectType   string `json:"subject_type"`
		SubjectID     string `json:"subject_id"`
		BeforeVersion string `json:"before_version"`
		AfterVersion  string `json:"after_version"`
	}
	if err := json.Unmarshal(payload, &event); err != nil || event.SubjectType != "sso_provider_role_source" || event.SubjectID != string(provider) || event.BeforeVersion != "0" || event.AfterVersion != "3" {
		t.Fatal("adoption lifecycle did not identify the source import instead of a provider transition", err)
	}
}

func TestNativeProviderRoleSourceAdoptionRejectsStaleRetiredAndDeletionAuthority(t *testing.T) {
	for _, kind := range []string{"stale-provider", "stale-mapping", "existing-active", "inactive", "old-source", "future-source", "source-tombstone", "provider-deletion"} {
		t.Run(kind, func(t *testing.T) {
			x, provider := newNativeProviderDeletionFixture(t)
			f := x.f
			request := sourceAdoptionRequest(t, string(provider), "reject-source-adoption")
			switch kind {
			case "stale-provider":
				request.ExpectedVersion--
			case "stale-mapping":
				request.MappingVersion++
			case "existing-active", "inactive", "old-source", "future-source", "source-tombstone":
				generation, active := 3, true
				if kind == "inactive" {
					active = false
				}
				if kind == "old-source" || kind == "source-tombstone" {
					generation = 2
				}
				if kind == "future-source" {
					generation = 4
				}
				if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source($1,$2,$3,$4::numeric,1,$5)`, string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider), generation, active); err != nil {
					t.Fatal(err)
				}
				if kind == "source-tombstone" {
					if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,3,1,decode(repeat('01',16),'hex'))`, string(x.proof.TenantID), string(x.proof.OrganizationID), string(provider)); err != nil {
						t.Fatal(err)
					}
				}
			case "provider-deletion":
				deleter := nativeProviderDeletionService(t, x.base, false)
				if _, err := deleter.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 3}); err != nil {
					t.Fatal(err)
				}
			}
			var before string
			const snapshot = `SELECT jsonb_build_object('provider',(SELECT jsonb_agg(to_jsonb(p)) FROM sso_providers.providers p),
 'source',(SELECT jsonb_agg(to_jsonb(s)) FROM organization.provider_role_sources s),
 'organization',(SELECT jsonb_agg(to_jsonb(o)) FROM organization.organizations o))::text`
			if err := f.pool.Raw().QueryRow(f.ctx, snapshot).Scan(&before); err != nil {
				t.Fatal(err)
			}
			service, err := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.Adopt(f.ctx, request)
			if err == nil || got.Adopted || got.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("stale, retired or deleted authority was adopted", err)
			}
			var after string
			if err := f.pool.Raw().QueryRow(f.ctx, snapshot).Scan(&after); err != nil || after != before {
				t.Fatal("rejected adoption rewrote existing authority", err)
			}
		})
	}
}

func TestNativeProviderRoleSourceAdoptionRequiredEffectsRollback(t *testing.T) {
	for _, boundary := range []string{"audit", "outbox"} {
		t.Run(boundary, func(t *testing.T) {
			x, provider := newNativeProviderDeletionFixture(t)
			f := x.f
			statement := `CREATE FUNCTION sso_providers.reject_source_adoption() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled source adoption audit rollback'; END $$;
 CREATE TRIGGER reject_source_adoption BEFORE INSERT ON audit.records FOR EACH ROW
 WHEN (NEW.action='identity.sso.provider.update' AND NEW.outcome=1)
	EXECUTE FUNCTION sso_providers.reject_source_adoption()`
			if boundary == "outbox" {
				statement = `CREATE FUNCTION sso_providers.reject_source_adoption() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled source adoption outbox rollback'; END $$;
 CREATE TRIGGER reject_source_adoption BEFORE INSERT ON outbox_messages FOR EACH ROW
 WHEN (NEW.topic='sso.provider_role_source_adopted.v1')
 EXECUTE FUNCTION sso_providers.reject_source_adoption()`
			}
			if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
				t.Fatal(err)
			}
			service, err := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := service.Adopt(f.ctx, sourceAdoptionRequest(t, string(provider), "source-adoption-required-effect-rollback"))
			if err == nil || got.Adopted || got.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("required effect failure reported committed adoption", err)
			}
			var sources, audits, events int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.provider_role_sources),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_role_source_adopted.v1')`).Scan(&sources, &audits, &events); err != nil || sources != 0 || audits != 0 || events != 0 {
				t.Fatal("failed required effect left partial adoption committed", err)
			}
		})
	}
}

func TestNativeProviderRoleSourceAdoptionRejectsUnselectedHistory(t *testing.T) {
	for _, missing := range []string{"provider-deletion", "source-deletion", "provider-projection", "source-policy"} {
		t.Run(missing, func(t *testing.T) {
			x, provider := newNativeProviderDeletionFixture(t)
			f := x.f
			statement := `DROP TRIGGER provider_role_source_change ON sso_providers.providers`
			switch missing {
			case "provider-deletion":
				statement = `DROP TRIGGER provider_role_source_change ON sso_providers.providers;
 DROP TRIGGER providers_deletion_tombstone_guard ON sso_providers.providers;
 ALTER TABLE sso_providers.providers DROP CONSTRAINT providers_deletion_denial_check;
 ALTER TABLE sso_providers.providers DROP COLUMN deletion_cascade_id`
			case "source-deletion":
				statement = `DROP TRIGGER organization_provider_role_source_deletion_guard ON organization.provider_role_sources`
			case "source-policy":
				statement = `ALTER TABLE organization.provider_role_sources DISABLE TRIGGER organization_provider_role_source_policy`
			}
			if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
				t.Fatal("select isolated legacy or unselected history", err)
			}
			service, err := ssopg.NewProviderRoleSourceAdoptionService(x.base, sourceAdoptionPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.Adopt(f.ctx, sourceAdoptionRequest(t, string(provider), "unselected-source-history"))
			if err == nil || result.Adopted || result.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unselected source profile admitted adoption", err)
			}
			var count int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.provider_role_sources`).Scan(&count); err != nil || count != 0 {
				t.Fatal("unselected history created source eligibility", err)
			}
		})
	}
}
