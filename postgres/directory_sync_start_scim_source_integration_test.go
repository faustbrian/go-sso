//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func directorySelectedStartRequest(t *testing.T, x directoryGroupApplyFixture, key string) ssopg.DirectorySyncStartRequest {
	t.Helper()
	return ssopg.DirectorySyncStartRequest{
		ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: x.providerVersion, MappingVersion: 1,
		Mode: ssopg.DirectorySyncApply, Key: directoryGenerationKey(t, key),
	}
}

type directorySelectedStartEffects struct {
	generations, audits, events int
}

func directorySelectedStartStoredEffects(t *testing.T, x directoryGroupApplyFixture) directorySelectedStartEffects {
	t.Helper()
	var out directorySelectedStartEffects
	f := x.provider.f
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.directory_sync_generations),
 (SELECT count(*) FROM audit.records WHERE action='identity.sso.directory-sync-start' AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.started.v1')`).Scan(&out.generations, &out.audits, &out.events); err != nil {
		t.Fatal("read selected Start generation and required effects", err)
	}
	return out
}

func revokeDirectorySelectedStartSource(t *testing.T, x directoryGroupApplyFixture) {
	t.Helper()
	// The existing child fixture installs the base SCIM migration, whose closed
	// states include revoked but not deletion-pending. Revoked exercises the same
	// no-new-source-admission boundary without requiring an unpublished migration.
	f := x.provider.f
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND state='active'`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("close the exact configured source fixture", err)
	}
}

func TestNativeDirectorySyncSelectedSCIMStartReplaysAfterSourceCloses(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	selected, err := x.sync.WithSCIMSource(x.groups)
	if err != nil {
		t.Fatal("select configured source for native Start", err)
	}
	request := directorySelectedStartRequest(t, x, "selected-scim-start-replay")
	started, err := selected.Start(f.ctx, request)
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || started.Completion.Validate() != nil ||
		started.Generation.ID == "" || started.Generation.Number != 1 || started.Generation.State != ssopg.DirectorySyncRunning ||
		started.Generation.Provider != request.ProviderID || started.Generation.ProviderVersion != request.ProviderVersion {
		t.Fatal("selected source did not commit the exact first generation", err)
	}
	if got := directorySelectedStartStoredEffects(t, x); got != (directorySelectedStartEffects{1, 1, 1}) {
		t.Fatal("selected Start did not commit exactly one generation, audit and lifecycle event", got)
	}
	canceled, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{
		GenerationID: started.Generation.ID, ExpectedVersion: started.Generation.Version,
		Key: directoryGenerationKey(t, "selected-scim-start-close-generation"),
	})
	if err != nil || canceled.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("close original generation so fresh Start has no active-run conflict", err)
	}
	revokeDirectorySelectedStartSource(t, x)
	before := directorySelectedStartStoredEffects(t, x)
	buckets, charges := directoryGenerationResourceCounters(t, f)

	for range 2 {
		replayed, err := selected.Start(f.ctx, request)
		if err != nil || !reflect.DeepEqual(replayed, started) {
			t.Fatal("committed key must return its original creation despite closed source and canceled current status", err)
		}
	}
	if gotBuckets, gotCharges := directoryGenerationResourceCounters(t, f); gotBuckets != buckets || gotCharges != charges {
		t.Fatal("committed selected replay reserved another source budget")
	}
	denied, err := x.provider.base.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{deny: true})
	if err != nil {
		t.Fatal(err)
	}
	denied, err = denied.WithSCIMSource(x.groups)
	if err != nil {
		t.Fatal("select source without reading its now-closed runtime state", err)
	}
	if out, err := denied.Start(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Generation != (ssopg.DirectorySyncGeneration{}) {
		t.Fatal("committed selected key bypassed current administrator authorization", err)
	}
	fresh := request
	fresh.Key = directoryGenerationKey(t, "selected-scim-start-fresh-closed")
	if out, err := selected.Start(f.ctx, fresh); !errors.Is(err, sso.ErrForbidden) || out.Generation != (ssopg.DirectorySyncGeneration{}) ||
		out.Completion.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("fresh selected Start admitted a closed configured source", err)
	}
	if got := directorySelectedStartStoredEffects(t, x); got != before {
		t.Fatal("replay or rejected fresh source created another generation or success effect", got)
	}
	legacy := request
	legacy.Key = directoryGenerationKey(t, "legacy-scim-start-after-source-close")
	if out, err := x.sync.Start(f.ctx, legacy); err != nil || out.Generation.Number != 2 || out.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selecting a source mutated the original legacy DirectorySync service", err)
	}
}

func TestNativeDirectorySyncSelectedSCIMStartRecoversLostCommitWithoutSourceReadmission(t *testing.T) {
	x := newDirectoryGroupApplyFixture(t)
	f := x.provider.f
	lossy, fault := providerLossService(t, f, x.provider.config, "INSERT INTO sso_providers.directory_sync_generations")
	lossy, err := lossy.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	start, err := lossy.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	start, err = start.WithSCIMSource(x.groups)
	if err != nil {
		t.Fatal(err)
	}
	request := directorySelectedStartRequest(t, x, "selected-scim-start-lost-commit")
	unknown, err := start.Start(f.ctx, request)
	if !fault.seen.Load() || !fault.lost.Load() || err == nil || unknown.Completion.Outcome != identity.CommitOutcomeUnknown ||
		unknown.Completion.Binding.CommandID == "" || unknown.Generation != (ssopg.DirectorySyncGeneration{}) {
		t.Fatal("lost selected Start acknowledgment exposed a generation or discarded its binding", err)
	}
	before := directorySelectedStartStoredEffects(t, x)
	if before != (directorySelectedStartEffects{1, 1, 1}) {
		t.Fatal("lost selected Start did not leave exactly its committed original", before)
	}
	revokeDirectorySelectedStartSource(t, x)
	healthy, err := x.sync.WithSCIMSource(x.groups)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := healthy.Start(f.ctx, request)
	if err != nil || recovered.Completion.Outcome != identity.CommitOutcomeCommitted || recovered.Completion.Binding != unknown.Completion.Binding ||
		recovered.Generation.ID != unknown.Completion.Binding.CommandID || recovered.Generation.Number != 1 || recovered.Generation.State != ssopg.DirectorySyncRunning {
		t.Fatal("source closure prevented exact committed selected Start recovery", err)
	}
	if got := directorySelectedStartStoredEffects(t, x); got != before {
		t.Fatal("selected lost-commit recovery repeated a durable effect", got)
	}
}

func TestNativeDirectorySyncSelectedSCIMStartIntentCannotChangeSourceSelection(t *testing.T) {
	for _, firstSelected := range []bool{false, true} {
		name := "legacy-to-selected"
		if firstSelected {
			name = "selected-to-legacy"
		}
		t.Run(name, func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t)
			selected, err := x.sync.WithSCIMSource(x.groups)
			if err != nil {
				t.Fatal(err)
			}
			first, changed := x.sync, selected
			if firstSelected {
				first, changed = selected, x.sync
			}
			request := directorySelectedStartRequest(t, x, "selected-scim-start-selection-intent")
			original, err := first.Start(x.provider.f.ctx, request)
			if err != nil || original.Completion.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("commit original selection intent", err)
			}
			before := directorySelectedStartStoredEffects(t, x)
			if out, err := changed.Start(x.provider.f.ctx, request); !errors.Is(err, sso.ErrConflict) || out.Generation != (ssopg.DirectorySyncGeneration{}) {
				t.Fatal("same key accepted changed SCIM source selection", err)
			}
			if got := directorySelectedStartStoredEffects(t, x); got != before {
				t.Fatal("changed source selection created a generation or success effect", got)
			}
		})
	}
}

func TestNativeDirectorySyncSelectedSCIMStartRejectsForeignConfiguredScope(t *testing.T) {
	for _, field := range []string{"tenant", "organization", "provider", "connection"} {
		t.Run(field, func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t)
			f := x.provider.f
			foreign := x.scope
			switch field {
			case "tenant":
				f.create(t, "org-test-other")
				foreign.TenantID = "org-test-other"
			case "organization":
				foreign.OrganizationID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
				prepared, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{
					Authentication: f.auth(directoryTestTenant, "owner"), CommandID: commandID(t), ID: foreign.OrganizationID,
					Slug: "foreign-source", Name: "Foreign source", CorrelationID: "selected-start-scope",
				}, "127.0.0.1")
				if err != nil {
					t.Fatal("prepare real foreign source organization", err)
				}
				if out, err := f.service.Execute(f.ctx, prepared); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("create real foreign source organization", err)
				}
			case "provider":
				foreign.ProviderID = "another-provider"
			case "connection":
				foreign.ConnectionID = "another-connection"
			}
			groups := createDirectorySelectedStartForeignSource(t, f, foreign)
			before := directorySelectedStartStoredEffects(t, x)
			selected, err := x.sync.WithSCIMSource(groups)
			if err == nil {
				out, startErr := selected.Start(f.ctx, directorySelectedStartRequest(t, x, "selected-scim-start-foreign-scope"))
				if startErr == nil || out.Generation != (ssopg.DirectorySyncGeneration{}) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("active foreign source satisfied the exact configured Start scope", field, startErr)
				}
			}
			if got := directorySelectedStartStoredEffects(t, x); got != before {
				t.Fatal("foreign source selection created a generation or success effect", got)
			}
		})
	}
}

func createDirectorySelectedStartForeignSource(t *testing.T, f *orgFixture, scope scim.Scope) *scimpostgres.GroupsService {
	t.Helper()
	// The original source remains active in the same database. Give this second
	// legitimate source its own authority scope instead of reinitializing the
	// original fixture's already-provisioned service authority.
	const actorID = "selected-start-foreign-service"
	const authorityNamespace = "selected-start-foreign-source"
	const policyID = "selected-start-foreign-policy"
	const keyID = "selected-start-foreign-envelope"
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(scope.TenantID) &&
			d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == actorID
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig(policyID, [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := scimpostgres.NewConfiguredCredential("selected-start-foreign-credential",
		authentication.NewBearerCredential("isolated-selected-start-foreign-source-credential-with-entropy"), [32]byte{0xd1})
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: policyID, Version: 1, Fields: []identity.FieldPolicy{{
		Name: "scim_user_name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar,
		Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead,
		WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1,
	}}}
	fields, err := identity.NewAttributeProcessor(schema, policy, func(_ context.Context, _ identity.NormalizationPolicy, scalar identity.AttributeScalar) (identity.AttributeScalar, error) {
		return scalar, nil
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 1,
		ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
			_, err := identity.ParseSubjectID(string(id))
			return err
		}, ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
	})
	if err != nil {
		t.Fatal("construct foreign source field policy", err)
	}
	config := scimpostgres.Config{
		Scope: scope, ConnectionVersion: 1, Credential: credential, CredentialExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond),
		ActorID: actorID, PolicyID: policyID, PolicyVersion: 1, ConfigurationID: "selected-start-foreign-v1", Authorization: policy,
		AuthorityNamespace: authorityNamespace, GlobalAuthorityID: f.profile.GlobalAuthorityID, Fields: fields, FieldSchema: schema,
		UserNameField: "scim_user_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query},
		IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: keyID, Limits: scim.DefaultLimits(),
		BaseURL: "https://foreign-directory.example.test/scim/v2", MaximumDuration: 3 * time.Second,
	}
	if _, err := authoritypg.InitializeAuthority(f.ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: authorization.TenantID(scope.TenantID), PolicyNamespace: authorityNamespace, SubjectID: actorID,
	}, time.Second); err != nil {
		t.Fatal("install separate foreign source service authority", err)
	}
	keys, err := keyring.New(map[string][]byte{keyID: bytes.Repeat([]byte{0xd5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	native, err := scimpostgres.NewService(f.pool, config, keys)
	if err != nil {
		t.Fatal("construct genuinely configured foreign source", err)
	}
	if installed, err := native.InitializeConfiguredConnection(f.ctx); err != nil || installed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install active foreign source connection", err)
	}
	groups, err := scimpostgres.NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal("select foreign source Groups", err)
	}
	return groups
}

func TestNativeDirectorySyncSelectedSCIMStartFencesSourceAtApplyAndFinal(t *testing.T) {
	for _, boundary := range []string{"apply", "final"} {
		t.Run(boundary, func(t *testing.T) {
			x := newDirectoryGroupApplyFixture(t)
			f := x.provider.f
			selected, err := x.sync.WithSCIMSource(x.groups)
			if err != nil {
				t.Fatal(err)
			}
			// Sequence calls survive rollback: they distinguish denial before the
			// generation INSERT from denial only at the final commit fence.
			probe := `CREATE SEQUENCE public.selected_start_insert_probe;
 CREATE FUNCTION public.selected_start_probe() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 PERFORM nextval('public.selected_start_insert_probe'); RETURN NEW; END $$;
 CREATE TRIGGER selected_start_probe BEFORE INSERT ON sso_providers.directory_sync_generations
 FOR EACH ROW EXECUTE FUNCTION public.selected_start_probe();
 CREATE FUNCTION public.selected_start_close_source() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 UPDATE scim.connections SET state='revoked',version=version+1
 WHERE tenant_id='org-test-basic' AND organization_id='01ARZ3NDEKTSV4RRFFQ69G5FAV'
 AND provider_id=TG_ARGV[0] AND connection_id='scim-source' AND state='active';
 IF NOT FOUND THEN RAISE EXCEPTION 'missing selected source fixture'; END IF;
 RETURN NEW; END $$;`
			if _, err := f.pool.Raw().Exec(f.ctx, probe); err != nil {
				t.Fatal("install transaction-boundary source fixture and rollback-surviving insert probe", err)
			}
			trigger := `CREATE TRIGGER selected_start_close_source AFTER INSERT ON identity.commands
 FOR EACH ROW WHEN (NEW.purpose='identity.sso.directory-sync-start')
 EXECUTE FUNCTION public.selected_start_close_source('` + x.scope.ProviderID + `')`
			if boundary == "final" {
				trigger = `CREATE TRIGGER selected_start_close_source AFTER INSERT ON sso_providers.directory_sync_generations
 FOR EACH ROW EXECUTE FUNCTION public.selected_start_close_source('` + x.scope.ProviderID + `')`
			}
			if _, err := f.pool.Raw().Exec(f.ctx, trigger); err != nil {
				t.Fatal("install source closure at the selected transaction boundary", err)
			}
			before := directorySelectedStartStoredEffects(t, x)
			out, err := selected.Start(f.ctx, directorySelectedStartRequest(t, x, "selected-scim-start-fence-"+boundary))
			if !errors.Is(err, sso.ErrForbidden) || out.Generation != (ssopg.DirectorySyncGeneration{}) || out.Completion.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("source closed after observation escaped the selected Start fence", boundary, err)
			}
			var inserted bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT is_called FROM public.selected_start_insert_probe`).Scan(&inserted); err != nil {
				t.Fatal("read the rollback-surviving generation insert probe", err)
			}
			if inserted != (boundary == "final") {
				t.Fatal("Apply must deny before generation insertion; final must reject its provisional insertion", boundary, inserted)
			}
			if got := directorySelectedStartStoredEffects(t, x); got != before {
				t.Fatal("source fence left a generation or required success effect committed", got)
			}
			if boundary == "final" {
				var state string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
					string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&state); err != nil || state != "active" {
					t.Fatal("final source fence did not roll back the whole provisional transaction", state, err)
				}
			}
		})
	}
}
