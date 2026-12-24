//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func installProviderEnforcement(t *testing.T, f *orgFixture) {
	t.Helper()
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	history := append(migrationList(nil), f.history...)
	for _, source := range []migrations.Source{ssopg.ProviderUpdateMigrationSource{Version: 321}, ssopg.ProviderEnforcementMigrationSource{Version: 327}} {
		more, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal("load additive enforcement schema", err)
		}
		history = append(history, more...)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = runner.Up(f.ctx); err != nil {
			t.Fatal("install additive enforcement schema", err)
		}
	}
}

func withProviderEnforcement(t *testing.T, service *ssopg.ProviderService) *ssopg.ProviderService {
	t.Helper()
	selected, err := service.WithEnforcementPolicyMetadata()
	if err != nil || selected == nil || selected == service {
		t.Fatal("select independent enforcement metadata without changing the legacy service", err)
	}
	return selected
}

func TestNativeProviderEnforcementMetadataRequiresPersistedOrganizationPolicy(t *testing.T) {
	f, legacy, _ := newProviderFixture(t)
	request := providerRequest(t, "https://enforcement-legacy.example.com", "enforcement-legacy")
	created, err := legacy.ProviderRegisterOidc(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("register genuine legacy provider", err)
	}
	installProviderEnforcement(t, f)
	selected := withProviderEnforcement(t, legacy)
	var policies int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.enforcement_policies`).Scan(&policies); err != nil || policies != 0 {
		t.Fatal("schema expansion backfilled an implicit enforcement policy", policies, err)
	}
	get := sso.ProviderGetRequest{OrganizationID: request.OrganizationID, ProviderID: sso.ProviderID(created.Provider.ID)}
	list := sso.ProviderListRequest{OrganizationID: request.OrganizationID, Limit: 10}
	if got, err := legacy.ProviderGet(f.ctx, get); err != nil || got.Provider.ID != created.Provider.ID || got.Provider.EnforcementVersion != 0 {
		t.Fatal("legacy provider reader acquired unselected policy metadata", err)
	}
	if got, err := selected.ProviderGet(f.ctx, get); !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(got, sso.ProviderGetResult{}) {
		t.Fatal("missing organization enforcement policy fabricated selected provider readiness", err)
	}
	if got, err := selected.ProviderList(f.ctx, list); !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(got, sso.ProviderListResult{}) {
		t.Fatal("missing organization enforcement policy disclosed selected provider listing", err)
	}

	second := providerRequest(t, "https://enforcement-selected.example.com", "enforcement-selected")
	registered, err := selected.ProviderRegisterOidc(f.ctx, second)
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.ID == "" {
		t.Fatal("selected registration could not initialize absent organization policy", err)
	}
	if got, err := selected.ProviderGet(f.ctx, get); err != nil || got.Provider.ID != created.Provider.ID || got.Provider.EnforcementVersion != 1 || got.Provider.Version != 1 {
		t.Fatal("older genuine provider could not adopt persisted organization enforcement metadata", err)
	}
	listed, err := selected.ProviderList(f.ctx, list)
	if err != nil || len(listed.Providers) != 2 || listed.NextCursor != "" {
		t.Fatal("selected provider list lost genuine providers", err)
	}
	for _, provider := range listed.Providers {
		if provider.EnforcementVersion != 1 || provider.Version != 1 || provider.Enabled {
			t.Fatal("selected provider list invented metadata version or login enablement")
		}
	}
	var version, mode string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,mode FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`, "org-test-basic", request.OrganizationID).Scan(&version, &mode); err != nil || version != "1" || mode != "disabled" {
		t.Fatal("selected registration did not persist explicit disabled version-one policy", err)
	}
}

func TestNativeProviderEnforcementRevisionSurvivesRetriesAndMetadataUpdate(t *testing.T) {
	f, legacy, _ := newProviderFixture(t)
	installProviderEnforcement(t, f)
	selected := withProviderEnforcement(t, legacy)
	request := providerRequest(t, "https://enforcement-revision.example.com", "enforcement-revision")
	created, err := selected.ProviderRegisterOidc(f.ctx, request)
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("register genuine provider with selected enforcement metadata", err)
	}
	// This is a storage-read fixture, not a production policy transition.
	// No enforcement mutation API or policy authority is supplied by M25.
	if tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET version=37 WHERE tenant_id=$1 AND organization_id=$2`, "org-test-basic", request.OrganizationID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("install independent persisted revision fixture", err)
	}
	for _, reader := range []*ssopg.ProviderService{legacy, selected} {
		recovered, err := reader.ProviderRegisterOidc(f.ctx, request)
		if err != nil || recovered.Provider.ID != created.Provider.ID || recovered.Completion.Binding != created.Completion.Binding {
			t.Fatal("registration original recovery changed under enforcement selection", err)
		}
	}
	second, err := selected.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://enforcement-another.example.com", "enforcement-another"))
	if err != nil || second.Provider.ID == "" || second.Provider.ID == created.Provider.ID {
		t.Fatal("second selected registration did not preserve existing organization policy", err)
	}
	bound, err := selected.ForOrganization(request.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := bound.ProviderUpdate(f.ctx, providerUpdateRequest(t, request, created.Provider.ID, 1, "enforcement-provider-update"))
	if err != nil || updated.Provider.Version != 2 {
		t.Fatal("independent provider metadata update failed", err)
	}
	get := sso.ProviderGetRequest{OrganizationID: request.OrganizationID, ProviderID: sso.ProviderID(created.Provider.ID)}
	got, err := selected.ProviderGet(f.ctx, get)
	if err != nil || got.Provider.Version != 2 || got.Provider.MappingVersion != 2 || got.Provider.EnforcementVersion != 37 || got.Provider.Enabled {
		t.Fatal("provider metadata version replaced independent enforcement revision", err)
	}
	if got, err := legacy.ProviderGet(f.ctx, get); err != nil || got.Provider.Version != 2 || got.Provider.EnforcementVersion != 0 {
		t.Fatal("unselected provider reader changed after selected writes", err)
	}
	listed, err := selected.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Limit: 1})
	if err != nil || len(listed.Providers) != 1 || listed.NextCursor == "" || listed.Providers[0].EnforcementVersion != 37 {
		t.Fatal("selected bounded page lost persisted enforcement revision", err)
	}
	next, err := selected.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Cursor: listed.NextCursor, Limit: 1})
	if err != nil || len(next.Providers) != 1 || next.NextCursor != "" || next.Providers[0].ID == listed.Providers[0].ID || next.Providers[0].EnforcementVersion != 37 {
		t.Fatal("selected continuation page changed scope or revision", err)
	}
	var version, mode string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,mode FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`, "org-test-basic", request.OrganizationID).Scan(&version, &mode); err != nil || version != "37" || mode != "disabled" {
		t.Fatal("recovery or selected registration reset persisted organization policy", err)
	}
}

func TestNativeProviderEnforcementBootstrapFailureRollsBackRegistration(t *testing.T) {
	f, legacy, _ := newProviderFixture(t)
	installProviderEnforcement(t, f)
	selected := withProviderEnforcement(t, legacy)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION sso_providers.reject_enforcement_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated enforcement failure'; END $$; CREATE TRIGGER reject_enforcement_fixture BEFORE INSERT ON sso_providers.enforcement_policies FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_enforcement_fixture()`); err != nil {
		t.Fatal("install bounded enforcement persistence failure fixture", err)
	}
	request := providerRequest(t, "https://enforcement-rollback.example.com", "enforcement-rollback")
	out, err := selected.ProviderRegisterOidc(f.ctx, request)
	if !errors.Is(err, sso.ErrUnavailable) || out.Provider.ID != "" || out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("policy persistence failure disclosed committed provider registration", out.Completion.Outcome, err)
	}
	var providers, policies, effects, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.providers),(SELECT count(*) FROM sso_providers.enforcement_policies),(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.register-oidc' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_registered.v1')`).Scan(&providers, &policies, &effects, &audits, &events); err != nil || providers != 0 || policies != 0 || effects != 0 || audits != 0 || events != 0 {
		t.Fatal("policy persistence failure leaked native transaction effects", providers, policies, effects, audits, events, err)
	}
}

func TestNativeProviderEnforcementPolicyJoinUsesExactTenantAndOrganization(t *testing.T) {
	f, legacy, config := newProviderFixture(t)
	installProviderEnforcement(t, f)
	selected := withProviderEnforcement(t, legacy)
	request := providerRequest(t, "https://enforcement-scoped.example.com", "enforcement-scoped")
	created, err := legacy.ProviderRegisterOidc(f.ctx, request)
	if err != nil {
		t.Fatal("register policy-less genuine provider", err)
	}
	f.create(t, "org-test-other")
	other, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-other", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	other = withProviderEnforcement(t, other)
	foreignRequest := providerRequest(t, "https://enforcement-foreign.example.com", "enforcement-foreign")
	if _, err := other.ProviderRegisterOidc(f.ctx, foreignRequest); err != nil {
		t.Fatal("register genuine same-ID organization in foreign tenant", err)
	}
	const secondOrganization = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	prepared, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: secondOrganization, Slug: "second", Name: "Second", CorrelationID: "enforcement-scope"}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare second genuine organization", err)
	}
	if out, err := f.service.Execute(f.ctx, prepared); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create second genuine organization", err)
	}
	secondRequest := providerRequest(t, "https://enforcement-second-org.example.com", "enforcement-second-org")
	secondRequest.OrganizationID = secondOrganization
	if _, err := selected.ProviderRegisterOidc(f.ctx, secondRequest); err != nil {
		t.Fatal("register genuine second organization policy", err)
	}
	get := sso.ProviderGetRequest{OrganizationID: request.OrganizationID, ProviderID: sso.ProviderID(created.Provider.ID)}
	if got, err := selected.ProviderGet(f.ctx, get); !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(got, sso.ProviderGetResult{}) {
		t.Fatal("foreign tenant or organization policy satisfied missing exact scope", err)
	}
	if got, err := selected.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Limit: 10}); !errors.Is(err, sso.ErrUnavailable) || !reflect.DeepEqual(got, sso.ProviderListResult{}) {
		t.Fatal("foreign tenant or organization policy satisfied exact scoped list", err)
	}
	if out, err := selected.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://enforcement-local-policy.example.com", "enforcement-local-policy")); err != nil || out.Provider.ID == "" {
		t.Fatal("initialize exact policy after foreign policies exist", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET version=CASE WHEN tenant_id='org-test-other' THEN 91 WHEN organization_id=$1 THEN 73 ELSE 37 END`, secondOrganization); err != nil {
		t.Fatal("install distinct scoped revision fixtures", err)
	}
	if got, err := selected.ProviderGet(f.ctx, get); err != nil || got.Provider.EnforcementVersion != 37 {
		t.Fatal("selected provider joined a foreign policy revision", err)
	}
	if got, err := other.ProviderGet(f.ctx, get); !errors.Is(err, sso.ErrForbidden) || got.Provider.ID != "" {
		t.Fatal("selected foreign tenant disclosed genuine provider", err)
	}
	if got, err := selected.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: secondOrganization, ProviderID: get.ProviderID}); !errors.Is(err, sso.ErrForbidden) || got.Provider.ID != "" {
		t.Fatal("selected foreign organization disclosed genuine provider", err)
	}
}
