//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type nativeDeletePolicy struct{ deny bool }

func (p nativeDeletePolicy) ObserveProviderDeleteAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	return (providerDisablePolicy{alter: func(e *ssopg.ProviderDisableAuthorizationEvidence) {
		if p.deny {
			e.Decision.Outcome = authorization.Deny
		}
	}}).ObserveProviderDisableAuthorization(ctx, dc, epoch)
}

func newNativeProviderDeletionFixture(t *testing.T) (providerEnableFixture, sso.ProviderID) {
	t.Helper()
	x := newProviderEnableFixture(t)
	f := x.f
	beforeProvider := enableRouteFixture(t, x, false)
	installNativeProviderDeletionHistory(t, f, true)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=true,deletion_legal_hold_version=2 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		string(x.proof.TenantID), string(x.proof.OrganizationID), string(beforeProvider)); err != nil {
		t.Fatal("establish the provider's durable hold snapshot", err)
	}
	return x, beforeProvider
}

func installNativeProviderDeletionHistory(t *testing.T, f *orgFixture, addProtocolRegistry bool) {
	t.Helper()
	history := []migrations.Source{
		organizationpg.DynamicRoleMigrationSource{Version: 814},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 815},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 816},
		ssopg.ProviderRoleSourceMigrationSource{Version: 817},
	}
	if addProtocolRegistry {
		history = append(history, ssopg.ProviderProtocolMigrationSource{Version: 818, ValidationVersion: 819})
	}
	history = append(history,
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 820, ValidationVersion: 821},
		ssopg.ProviderDeletionMigrationSource{Version: 822, ValidationVersion: 823},
		ssopg.ProviderDeletionAdmissionMigrationSource{Version: 824},
		ssopg.ProviderDeletionRoleProjectionMigrationSource{Version: 825},
	)
	for _, migration := range history {
		steps, err := migration.Load(f.ctx)
		if err != nil {
			t.Fatal("load selected deletion history", err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("apply selected deletion history", step.Version(), err)
			}
		}
	}
}

func nativeProviderDeletionService(t *testing.T, base *ssopg.ProviderService, deny bool) *ssopg.ProviderService {
	t.Helper()
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	svc, err := base.WithProviderDeletion(ssopg.ProviderDeletionConfig{
		Authorization: nativeDeletePolicy{deny: deny}, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour,
	})
	if err != nil {
		t.Fatal("select native provider deletion with explicitly pinned consumers", err)
	}
	return svc
}

func TestNativeProviderDeletionCommitsPendingOnceAndDeniesLocalUse(t *testing.T) {
	x, beforeProvider := newNativeProviderDeletionFixture(t)
	f := x.f
	router := newProviderRouter(t, x, 4)
	assertRoute(t, x, router, x.proof.Domain, beforeProvider, beforeProvider, nil)
	selectService := func(deny bool) *ssopg.ProviderService {
		return nativeProviderDeletionService(t, x.base, deny)
	}
	const state = `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`
	var beforeOrg string
	if err := f.pool.Raw().QueryRow(f.ctx, state, string(x.proof.TenantID), string(x.proof.OrganizationID)).Scan(&beforeOrg); err != nil {
		t.Fatal("observe original owning organization version", err)
	}
	request := sso.ProviderDeleteRequest{ProviderID: string(beforeProvider), ExpectedVersion: 3}
	if result, err := selectService(true).ProviderDelete(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || result.Cascade.CascadeID != "" {
		t.Fatal("denied policy admitted or disclosed a cascade", err)
	}
	stale := request
	stale.ExpectedVersion--
	if result, err := selectService(false).ProviderDelete(f.ctx, stale); !errors.Is(err, sso.ErrConflict) || result.Cascade.CascadeID != "" {
		t.Fatal("stale provider revision changed the admission", err)
	}
	result, err := selectService(false).ProviderDelete(f.ctx, request)
	if err != nil || result.Cascade.Validate() != nil || result.Cascade.Generation != 1 || result.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("authorized provider deletion did not return one real pending cascade", err)
	}
	assertRoute(t, x, router, x.proof.Domain, beforeProvider, "", sso.ErrForbidden)
	replay, err := selectService(false).ProviderDelete(f.ctx, request)
	if err != nil || replay.Cascade.CascadeID != result.Cascade.CascadeID || replay.Cascade.Generation != result.Cascade.Generation || replay.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("repeat did not recover the original exact pending generation", err)
	}
	if replay, err := selectService(true).ProviderDelete(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || replay.Cascade.CascadeID != "" {
		t.Fatal("disclosure policy denial exposed the original result", err)
	}
	const effects = `SELECT
 p.enabled,p.metadata_version::text,(o.version-1)::text,
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades WHERE legal_hold AND legal_hold_version=2),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE state='pending'),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.delete' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
 (SELECT payload FROM outbox_messages WHERE topic='enterprise_provider.deletion_requested.v1')
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`
	var enabled bool
	var version, orgPredecessor string
	var cascades, consumers, audits, terminal int
	var payload []byte
	if err := f.pool.Raw().QueryRow(f.ctx, effects, string(x.proof.TenantID), string(x.proof.OrganizationID), request.ProviderID).
		Scan(&enabled, &version, &orgPredecessor, &cascades, &consumers, &audits, &terminal, &payload); err != nil || enabled || version != "4" || orgPredecessor != beforeOrg || cascades != 1 || consumers != 9 || audits != 1 || terminal != 0 {
		t.Fatal("provider, organization, audit and frozen consumers did not commit exactly once", err)
	}
	var event struct {
		CascadeID         string `json:"cascade_id"`
		CascadeGeneration string `json:"cascade_generation"`
		AfterVersion      string `json:"after_version"`
		SubjectID         string `json:"subject_id"`
	}
	if err := json.Unmarshal(payload, &event); err != nil || event.CascadeID != string(result.Cascade.CascadeID) || event.CascadeGeneration != "1" || event.AfterVersion != "4" || event.SubjectID != request.ProviderID {
		t.Fatal("the original outbox event did not bind the same pending cascade", err)
	}
}

func TestNativeProviderDeletionPreservesExistingProtocolMetadata(t *testing.T) {
	assertPending := func(t *testing.T, x providerEnableFixture, service *ssopg.ProviderService, provider, protocol string, version uint64) {
		t.Helper()
		installNativeProviderDeletionHistory(t, x.f, false)
		result, err := nativeProviderDeletionService(t, service, false).ProviderDelete(x.f.ctx, sso.ProviderDeleteRequest{
			ProviderID: provider, ExpectedVersion: version,
		})
		if err != nil || result.Cascade.Validate() != nil || result.Cascade.Status != organization.CascadeDeletionPending {
			t.Fatal("delete did not admit the actual stored protocol", err)
		}
		var storedProtocol, storedVersion string
		var enabled bool
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT protocol,metadata_version::text,enabled
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
			string(x.proof.TenantID), string(x.proof.OrganizationID), provider).Scan(&storedProtocol, &storedVersion, &enabled); err != nil ||
			enabled || storedProtocol != protocol || storedVersion != strconv.FormatUint(version+1, 10) {
			t.Fatal("provider deletion lost the exact protocol or successor", err)
		}
	}
	t.Run("enabled-oauth2", func(t *testing.T) {
		x := newProviderOAuthLoginStartFixture(t)
		route, err := sso.NewDomainRouteRequest(x.enable.proof.TenantID, x.enable.proof.Domain, x.profile.ProviderID)
		if err != nil {
			t.Fatal(err)
		}
		if selected, err := x.router.RouteOAuth2(x.enable.f.ctx, route); err != nil || selected.Value != string(x.profile.ProviderID) {
			t.Fatal("OAuth provider was not routable before deletion", err)
		}
		assertPending(t, x.enable, x.providers, string(x.profile.ProviderID), "oauth2", 3)
		if selected, err := x.router.RouteOAuth2(x.enable.f.ctx, route); !errors.Is(err, sso.ErrForbidden) || selected.Value != "" {
			t.Fatal("deleted OAuth provider was still routable", err)
		}
	})
	t.Run("already-disabled-saml", func(t *testing.T) {
		x := newProviderSAMLActivationFixture(t)
		assertPending(t, x, x.base, x.request.ProviderID, "saml", 2)
	})
}
