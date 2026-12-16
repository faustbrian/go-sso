//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func directoryStartSourcePassFixture(t *testing.T) directoryGroupApplyFixture {
	t.Helper()
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	custody, err := (ssopg.DirectorySyncMixedCustodyMigrationSource{Version: 700}).Load(f.ctx)
	if err != nil || len(custody) != 1 {
		t.Fatal("load native pending-original expansion", err)
	}
	frontier, err := (ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil || len(frontier) != 1 {
		t.Fatal("load native source-pass expansion", err)
	}
	for _, migration := range []string{custody[0].UpSQL(), frontier[0].UpSQL()} {
		if _, err := tx.Exec(f.ctx, migration); err != nil {
			t.Fatal("install published native schema, not a seeded frontier", err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return x
}

type directoryStartSourcePassStored struct {
	connection, epoch, phase *string
	deadline                 *time.Time
	cursor, terminal         []byte
}

func directoryStartSourcePassRead(t *testing.T, x directoryGroupApplyFixture, id identity.CommandID) directoryStartSourcePassStored {
	t.Helper()
	var stored directoryStartSourcePassStored
	err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT source_pass_connection_version::text,
 source_pass_epoch::text,source_pass_phase,source_pass_valid_until,source_pass_cursor,source_pass_terminal
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(id)).Scan(
		&stored.connection, &stored.epoch, &stored.phase, &stored.deadline, &stored.cursor, &stored.terminal)
	if err != nil {
		t.Fatal("read only the frontier created by authenticated native Start", err)
	}
	t.Cleanup(func() { clear(stored.cursor); clear(stored.terminal) })
	return stored
}

func TestNativeDirectorySyncSourcePassStartPersistsFirstUserSelectorAndRestartsNativeOwner(t *testing.T) {
	for _, profile := range []string{"standard", "source", "source-pass"} {
		t.Run(profile, func(t *testing.T) {
			x := directoryStartSourcePassFixture(t)
			f := x.provider.f
			ids := []string{x.userID, directoryUserInventoryPageCreate(t, x, "SourcePassSecondUser")}
			slices.Sort(ids)
			selected := x.sync
			var err error
			switch profile {
			case "source":
				selected, err = selected.WithSCIMSource(x.groups)
			case "source-pass":
				selected, err = selected.WithSCIMSourcePass(x.groups)
			}
			if err != nil {
				t.Fatal("select the public Start profile", err)
			}
			request := directorySelectedStartRequest(t, x, "source-pass-start-profile")
			before := time.Now().UTC()
			started, err := selected.Start(f.ctx, request)
			if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted || started.Completion.Validate() != nil ||
				started.Generation.ID == "" || started.Generation.State != ssopg.DirectorySyncRunning || started.Generation.Number != 1 {
				t.Fatal("commit the authenticated administrator's native Start", err)
			}
			stored := directoryStartSourcePassRead(t, x, started.Generation.ID)
			if profile != "source-pass" {
				if !reflect.DeepEqual(stored, directoryStartSourcePassStored{}) {
					t.Fatal("an incumbent Start profile acquired source-pass custody")
				}
			} else {
				if stored.connection == nil || *stored.connection != "1" || stored.epoch == nil || stored.phase == nil || *stored.phase != "users-start" ||
					stored.deadline == nil || !stored.deadline.After(before) || len(stored.cursor) == 0 || len(stored.cursor) > 8192 || len(stored.terminal) != 0 {
					t.Fatal("Start did not retain bounded original before-first custody in the generation transaction")
				}
				for _, id := range ids {
					if bytes.Contains(stored.cursor, []byte(id)) {
						t.Fatal("generation retained a plaintext resource selector")
					}
				}
				owner := directoryStartSourcePassReconstruct(t, x, 0xd5)
				budget := scim.SnapshotBudget{Resources: 1, Bytes: scim.DefaultLimits().SnapshotBytes}
				page, err := owner.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget)
				epoch, parseErr := strconv.ParseUint(*stored.epoch, 10, 64)
				if err != nil || parseErr != nil || epoch == 0 || len(page.Users) != 1 || page.Users[0].ResourceID != ids[0] || page.Complete ||
					page.Epoch != (scimpostgres.DirectorySourceEpoch{Scope: x.scope, ConnectionVersion: 1, Revision: epoch}) ||
					page.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) || page.Terminal != (scimpostgres.DirectoryUserInventoryTerminal{}) {
					t.Fatal("reconstructed native owner did not open Start's exact epoch and empty first-page keyset", err)
				}
				retry, err := owner.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget)
				if err != nil || !reflect.DeepEqual(retry, page) {
					t.Fatal("first-page retry changed opaque original authority, deadline or keyset", err)
				}
				if got, err := owner.ContinueSealedDirectoryUserInventoryPage(f.ctx, stored.cursor, budget); err == nil || !reflect.DeepEqual(got, scimpostgres.DirectoryUserInventoryPage{}) {
					t.Fatal("before-first custody was accepted as an ordinary User continuation")
				}
				if got, err := owner.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, stored.cursor, budget); err == nil || !reflect.DeepEqual(got, scimpostgres.DirectoryGroupInventoryPage{}) {
					t.Fatal("before-first custody was accepted as an exhausted User terminal")
				}
				wrongKey := directoryStartSourcePassReconstruct(t, x, 0xe5)
				if got, err := wrongKey.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget); err == nil || !reflect.DeepEqual(got, scimpostgres.DirectoryUserInventoryPage{}) {
					t.Fatal("different native keyset opened retained original custody")
				}
				if got := directoryStartSourcePassRead(t, x, started.Generation.ID); !reflect.DeepEqual(got, stored) {
					t.Fatal("native selection changed stored Start deadline, epoch or original bytes")
				}
			}
			if got := directorySelectedStartStoredEffects(t, x); got != (directorySelectedStartEffects{1, 1, 1}) {
				t.Fatal("Start or read-only native selection duplicated durable effects", got)
			}
			for _, replacement := range []string{"standard", "source", "source-pass"} {
				if replacement == profile {
					continue
				}
				changed := x.sync
				switch replacement {
				case "source":
					changed, err = changed.WithSCIMSource(x.groups)
				case "source-pass":
					changed, err = changed.WithSCIMSourcePass(x.groups)
				}
				if err != nil {
					t.Fatal(err)
				}
				if out, err := changed.Start(f.ctx, request); !errors.Is(err, sso.ErrConflict) || out.Generation != (ssopg.DirectorySyncGeneration{}) {
					t.Fatal("same Start key substituted a different source profile", replacement, err)
				}
			}
			if got := directorySelectedStartStoredEffects(t, x); got != (directorySelectedStartEffects{1, 1, 1}) {
				t.Fatal("profile conflicts repeated durable effects", got)
			}
		})
	}
}

func TestNativeDirectorySyncSourcePassStartRecoversOriginalAfterReadContinuationAndClosure(t *testing.T) {
	x := directoryStartSourcePassFixture(t)
	f := x.provider.f
	ids := []string{x.userID, directoryUserInventoryPageCreate(t, x, "SourcePassRecoveryUser")}
	slices.Sort(ids)
	lossy, fault := providerLossService(t, f, x.provider.config, "INSERT INTO sso_providers.directory_sync_generations")
	provider, err := lossy.ForOrganization(string(x.scope.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := provider.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	selected, err = selected.WithSCIMSourcePass(x.groups)
	if err != nil {
		t.Fatal(err)
	}
	request := directorySelectedStartRequest(t, x, "source-pass-start-lost-ack")
	unknown, err := selected.Start(f.ctx, request)
	if !fault.seen.Load() || !fault.lost.Load() || err == nil || unknown.Completion.Outcome != identity.CommitOutcomeUnknown ||
		unknown.Completion.Binding.CommandID == "" || unknown.Generation != (ssopg.DirectorySyncGeneration{}) {
		t.Fatal("lost Start acknowledgment exposed a generation or discarded recovery binding", err)
	}
	stored := directoryStartSourcePassRead(t, x, unknown.Completion.Binding.CommandID)
	if stored.phase == nil || *stored.phase != "users-start" || stored.deadline == nil || len(stored.cursor) == 0 {
		t.Fatal("unknown acknowledgment did not leave selector atomically with original generation")
	}
	healthy, err := x.sync.WithSCIMSourcePass(directoryStartSourcePassReconstruct(t, x, 0xd5))
	if err != nil {
		t.Fatal(err)
	}
	original, err := healthy.Start(f.ctx, request)
	if err != nil || original.Completion.Outcome != identity.CommitOutcomeCommitted || original.Completion.Validate() != nil ||
		original.Completion.Binding != unknown.Completion.Binding || original.Generation.ID != unknown.Completion.Binding.CommandID {
		t.Fatal("reconstructed selected owner did not recover exact committed Start", err)
	}
	owner := directoryStartSourcePassReconstruct(t, x, 0xd5)
	budget := scim.SnapshotBudget{Resources: 1, Bytes: scim.DefaultLimits().SnapshotBytes}
	first, err := owner.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget)
	if err != nil || len(first.Users) != 1 || first.Users[0].ResourceID != ids[0] || first.Complete {
		t.Fatal("read real original first page before continuation", err)
	}
	tailBudget := budget
	tailBudget.Resources = 2
	tail, err := owner.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, tailBudget)
	if err != nil || len(tail.Users) != 1 || tail.Users[0].ResourceID != ids[1] || !tail.Complete || tail.Epoch != first.Epoch {
		t.Fatal("continue the original native keyset without advancing SSO", err)
	}
	if again, err := owner.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget); err != nil || !reflect.DeepEqual(again, first) {
		t.Fatal("continued native reads consumed or renewed the retained original first-page selector", err)
	}
	if replay, err := healthy.Start(f.ctx, request); err != nil || !reflect.DeepEqual(replay, original) {
		t.Fatal("native continuation replaced original Start recovery", err)
	}
	canceled, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: original.Generation.ID,
		ExpectedVersion: original.Generation.Version, Key: directoryGenerationKey(t, "source-pass-start-cancel")})
	if err != nil || canceled.Generation.State != ssopg.DirectorySyncCanceled {
		t.Fatal("close current generation through its normal owner", err)
	}
	revokeDirectorySelectedStartSource(t, x)
	effects := directorySelectedStartStoredEffects(t, x)
	buckets, charges := directoryGenerationResourceCounters(t, f)
	for range 2 {
		if replay, err := healthy.Start(f.ctx, request); err != nil || !reflect.DeepEqual(replay, original) {
			t.Fatal("closed source or changed current state prevented exact original Start recovery", err)
		}
	}
	if got := directoryStartSourcePassRead(t, x, original.Generation.ID); !reflect.DeepEqual(got, stored) {
		t.Fatal("recovery renewed the original deadline, epoch, phase or selector")
	}
	if got, err := owner.ReadSealedDirectoryUserInventoryStart(f.ctx, stored.cursor, budget); err == nil || !reflect.DeepEqual(got, scimpostgres.DirectoryUserInventoryPage{}) {
		t.Fatal("recoverable Start receipt re-admitted a closed source")
	}
	fresh := request
	fresh.Key = directoryGenerationKey(t, "source-pass-start-fresh-closed")
	if out, err := healthy.Start(f.ctx, fresh); !errors.Is(err, sso.ErrForbidden) || out.Generation != (ssopg.DirectorySyncGeneration{}) {
		t.Fatal("fresh selected Start admitted closed source", err)
	}
	denied, err := x.provider.base.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{deny: true})
	if err != nil {
		t.Fatal(err)
	}
	denied, err = denied.WithSCIMSourcePass(x.groups)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := denied.Start(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || out.Generation != (ssopg.DirectorySyncGeneration{}) {
		t.Fatal("exact recovery bypassed current administrator permission", err)
	}
	if got := directorySelectedStartStoredEffects(t, x); got != effects || got != (directorySelectedStartEffects{1, 1, 1}) {
		t.Fatal("recovery or rejected admission repeated durable Start effects", got)
	}
	if gotBuckets, gotCharges := directoryGenerationResourceCounters(t, f); gotBuckets != buckets || gotCharges != charges {
		t.Fatal("exact recovery reserved a new source budget")
	}
}

// Reconstruct the existing fixture configuration and retained key only. This
// deliberately never initializes a connection or authority and never observes
// a replacement source admission. It leaves the private actor's permissions as-is.
func directoryStartSourcePassReconstruct(t *testing.T, x directoryGroupApplyFixture, keyByte byte) *scimpostgres.GroupsService {
	t.Helper()
	f := x.provider.f
	var expiry time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT expires_at FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&expiry); err != nil {
		t.Fatal("restore exact original deployment expiry", err)
	}
	const policyID, keyID = "scim-directory-fixture", "scim-directory-envelope"
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.scope.TenantID) &&
			d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig(policyID, [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := scimpostgres.NewConfiguredCredential("directory-credential",
		authentication.NewBearerCredential("isolated-scim-directory-fixture-credential-with-entropy"), [32]byte{0xd1})
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: policyID, Version: 1}
	for _, name := range []string{"scim_user_name", "scim_display_name"} {
		schema.Fields = append(schema.Fields, identity.FieldPolicy{Name: name, Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar,
			Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem,
			Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1})
	}
	fields, err := identity.NewAttributeProcessor(schema, policy, func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
		return value, nil
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 1,
		ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
			_, err := identity.ParseSubjectID(string(id))
			return err
		}, ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{keyID: bytes.Repeat([]byte{keyByte}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	native, err := scimpostgres.NewService(f.pool, scimpostgres.Config{
		Scope: x.scope, ConnectionVersion: 1, Credential: credential, CredentialExpiresAt: expiry.UTC(),
		ActorID: directoryTestActor, PolicyID: policyID, PolicyVersion: 1, ConfigurationID: "scim-directory-fixture-v1", Authorization: policy,
		AuthorityNamespace: directoryTestAuthority, GlobalAuthorityID: f.profile.GlobalAuthorityID, Fields: fields, FieldSchema: schema,
		UserNameField: "scim_user_name", DisplayNameField: "scim_display_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query},
		IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: keyID, Limits: scim.DefaultLimits(), BaseURL: "https://directory.example.test/scim/v2", MaximumDuration: 3 * time.Second,
	}, keys)
	if err != nil {
		t.Fatal("reconstruct native owner without initialization or new admission", err)
	}
	groups, err := scimpostgres.NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	return groups
}
