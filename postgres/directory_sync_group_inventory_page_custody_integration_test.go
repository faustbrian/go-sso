//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type directoryGroupInventoryCustodyProcessInput struct {
	Database string
	Targeted bool
	Scope    scim.Scope
	Expiry   time.Time
	Groups   []string
	User     string
	Retained []byte
	Budget   directoryGroupInventoryCustodyProcessBudget
}

// Test-only process transport leaves the production budget's serialization
// prohibition intact and reconstructs the bounded API input in the child.
type directoryGroupInventoryCustodyProcessBudget struct {
	GroupResources int
	GroupBytes     int
	UserResources  int
	UserBytes      int
	MaximumEdges   int
}

func (b directoryGroupInventoryCustodyProcessBudget) native() ssopg.DirectoryGroupInventoryDriftPageBudget {
	return ssopg.DirectoryGroupInventoryDriftPageBudget{
		GroupBudget: scim.SnapshotBudget{Resources: b.GroupResources, Bytes: b.GroupBytes},
		UserBudget:  scim.SnapshotBudget{Resources: b.UserResources, Bytes: b.UserBytes}, MaximumEdges: b.MaximumEdges,
	}
}

func TestDirectoryGroupInventoryCustodyProcessBudgetTransport(t *testing.T) {
	original := directoryGroupInventoryCustodyProcessInput{Budget: directoryGroupInventoryCustodyProcessBudget{GroupResources: 1, GroupBytes: 4096, UserResources: 2, UserBytes: 8192, MaximumEdges: 3}}
	wire, err := json.Marshal(original)
	if err != nil {
		t.Fatal("encode private scalar process budget", err)
	}
	var restored directoryGroupInventoryCustodyProcessInput
	if err := json.Unmarshal(wire, &restored); err != nil {
		t.Fatal("decode private scalar process budget", err)
	}
	want := ssopg.DirectoryGroupInventoryDriftPageBudget{GroupBudget: scim.SnapshotBudget{Resources: 1, Bytes: 4096}, UserBudget: scim.SnapshotBudget{Resources: 2, Bytes: 8192}, MaximumEdges: 3}
	if restored.Budget.native() != want {
		t.Fatal("private process budget changed bounded native input")
	}
	if _, err := json.Marshal(want); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("production budget serialization prohibition changed", err)
	}
}

func directoryGroupInventoryCustodyOwner(t *testing.T, service *ssopg.DirectoryGroupSyncService, crypto *envelope.Service) *ssopg.DirectoryGroupInventoryDriftPageCustody {
	t.Helper()
	owner, err := ssopg.NewDirectoryGroupInventoryDriftPageCustody(service, crypto, "provider-custody")
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

func directoryGroupInventoryCustodyPageDigest(t *testing.T, page ssopg.DirectoryGroupInventoryDriftPage) [32]byte {
	t.Helper()
	type source scimpostgres.DirectoryUserInventoryEntry
	type drift scimorganization.DirectoryMembershipDrift
	type entry struct {
		GroupID     string
		Revision    scim.Version
		Generation  uint64
		Command     identity.CommandID
		Member      string
		User        source
		Team        string
		Disposition ssopg.DirectoryGroupInventoryDisposition
		Drift       drift
	}
	projection := struct {
		Entries                  []entry
		Scope                    scim.Scope
		ConnectionVersion, Epoch uint64
		Complete, Next           bool
	}{Scope: page.Epoch.Scope, ConnectionVersion: page.Epoch.ConnectionVersion, Epoch: page.Epoch.Revision, Complete: page.Complete, Next: page.Next != (ssopg.DirectoryGroupInventoryDriftPageCursor{})}
	for _, member := range page.Memberships {
		projection.Entries = append(projection.Entries, entry{GroupID: member.GroupID, Revision: member.GroupRevision, Generation: member.GroupGeneration, Command: member.GroupCommandID, Member: member.MemberResourceID, User: source(member.User), Team: string(member.TeamID), Disposition: member.Disposition, Drift: drift(member.Drift)})
	}
	wire, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	return sha256.Sum256(wire)
}

func TestNativeDirectoryGroupInventoryPageCustodyRestartsRealPostgresReadOnly(t *testing.T) {
	const child = "SSO_GROUP_INVENTORY_CUSTODY_PG_CHILD"
	if os.Getenv(child) == "1" {
		var input directoryGroupInventoryCustodyProcessInput
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		service, owner := directoryGroupInventoryCustodyProcessOwner(t, input)
		budget := input.Budget.native()
		page, err := owner.Continue(t.Context(), input.Retained, budget)
		if err != nil || len(page.Memberships) != 1 || page.Complete || page.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
			t.Fatal("new process could not continue original Group preview", err)
		}
		if page.Memberships[0].Disposition != ssopg.DirectoryGroupInventoryMapped || page.Memberships[0].Drift.Kind != scimorganization.DirectoryMembershipDriftMissingSourceGrant || !page.Memberships[0].Drift.LocalGrant {
			t.Fatal("restart skipped genuine source mapping or local attribution")
		}
		next, err := owner.SealCursor(t.Context(), page.Next)
		if err != nil {
			t.Fatal("retain native Group successor in new process", err)
		}
		defer clear(next)
		tail, err := owner.Continue(t.Context(), next, budget)
		if err != nil || len(tail.Memberships) != 1 || tail.Epoch != page.Epoch {
			t.Fatal("retained Group successor lost original epoch", err)
		}
		ordinary, err := service.ContinueInventoryDriftPage(t.Context(), page.Next, budget)
		if err != nil || directoryGroupInventoryCustodyPageDigest(t, ordinary) != directoryGroupInventoryCustodyPageDigest(t, tail) {
			t.Fatal("restored Group cursor lost ordinary read-only semantics", err)
		}
		end, err := service.ContinueInventoryDriftPage(t.Context(), tail.Next, budget)
		if err != nil || !end.Complete || len(end.Memberships) != 0 || end.Next != (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
			t.Fatal("retained original Group epoch failed to exhaust", err)
		}
		fmt.Printf("group-preview:%d:%x:%x\n", os.Getpid(), directoryGroupInventoryCustodyPageDigest(t, page), directoryGroupInventoryCustodyPageDigest(t, tail))
		return
	}
	for _, targeted := range []bool{false, true} {
		t.Run(fmt.Sprintf("targeted=%t", targeted), func(t *testing.T) {
			directoryGroupInventoryCustodyRestart(t, targeted, child)
		})
	}
}

func directoryGroupInventoryCustodyRestart(t *testing.T, targeted bool, child string) {
	t.Helper()
	x := directoryGroupInventoryPageFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	if targeted {
		directoryGroupInventoryUnreferencedUser(t, x)
	}
	ids := []string{x.groupID}
	for _, name := range []string{"CustodyGroupSecond", "CustodyGroupThird"} {
		ids = append(ids, directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, name), 201))
	}
	generation := x.start(t)
	config := directoryGroupInventoryPageConfig(t, x, ids)
	service := directoryGroupInventoryInspector(t, x, f.pool, config)
	if targeted {
		service = directoryGroupTargetedPreview(t, service)
	}
	owner := directoryGroupInventoryCustodyOwner(t, service, x.provider.config.Envelope)
	request := directoryGroupInventoryRequest(generation)
	request.GroupBudget.Resources = 1
	request.UserBudget.Resources = 1
	request.MaximumEdges = 1
	budget := directoryGroupInventoryPageBudget(request)
	before := captureDirectoryDriftState(t, x, generation.ID)
	first, err := service.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || len(first.Memberships) != 1 || first.Complete {
		t.Fatal("genuine original Group preview", err)
	}
	retained, err := owner.SealCursor(f.ctx, first.Next)
	if err != nil || len(retained) == 0 {
		t.Fatal("retain original Group preview", err)
	}
	defer clear(retained)
	want, err := service.ContinueInventoryDriftPage(f.ctx, first.Next, budget)
	if err != nil {
		t.Fatal(err)
	}
	wantTail, err := service.ContinueInventoryDriftPage(f.ctx, want.Next, budget)
	if err != nil {
		t.Fatal(err)
	}
	var expiry time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT expires_at FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	// Original source configuration uses UTC; pgx returns Local timestamptz.
	// Preserve its JSON representation because the native profile commits it.
	input, err := json.Marshal(directoryGroupInventoryCustodyProcessInput{Database: f.database, Targeted: targeted, Scope: x.scope, Expiry: expiry.UTC(), Groups: ids, User: x.userID, Retained: retained,
		Budget: directoryGroupInventoryCustodyProcessBudget{GroupResources: budget.GroupBudget.Resources, GroupBytes: budget.GroupBudget.Bytes, UserResources: budget.UserBudget.Resources, UserBytes: budget.UserBudget.Bytes, MaximumEdges: budget.MaximumEdges}})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestNativeDirectoryGroupInventoryPageCustodyRestartsRealPostgresReadOnly$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	if command.ProcessState == nil || command.ProcessState.Pid() == os.Getpid() {
		t.Fatal("Group restart witness did not use a distinct real process")
	}
	marker := fmt.Sprintf("group-preview:%d:%x:%x\n", command.ProcessState.Pid(), directoryGroupInventoryCustodyPageDigest(t, want), directoryGroupInventoryCustodyPageDigest(t, wantTail))
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatal("real restart changed original Group keyset/epoch/mapping/attribution", err, string(output))
	}
	if captureDirectoryDriftState(t, x, generation.ID) != before {
		t.Fatal("restarted Group preview changed grants,generation,commands,audit or events")
	}
}

// Recompose the same disposable deployment without initialization or fresh
// source observation. The source and SSO policy/keys are the fixture originals;
// mapping IDs are the trusted deployment's exact original mapping inputs.
func directoryGroupInventoryCustodyProcessOwner(t *testing.T, input directoryGroupInventoryCustodyProcessInput) (*ssopg.DirectoryGroupSyncService, *ssopg.DirectoryGroupInventoryDriftPageCustody) {
	t.Helper()
	if len(input.Groups) == 0 {
		t.Fatal("original mapped Group IDs required for restart")
	}
	dsn := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN")
	parsed, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || !isLoopbackFixture(parsed) || !strings.HasPrefix(input.Database, "organization_test_") {
		t.Fatal("explicit disposable loopback organization fixture required")
	}
	pool, err := database.Connect(t.Context(), database.Config{DSN: dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error { config.ConnConfig.Database = input.Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close restarted Group preview pool", err)
		}
	})
	const sourcePolicyID, sourceKeyID = "scim-directory-fixture", "scim-directory-envelope"
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(input.Scope.TenantID) && d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig(sourcePolicyID, [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := scimpostgres.NewConfiguredCredential("directory-credential", authentication.NewBearerCredential("isolated-scim-directory-fixture-credential-with-entropy"), [32]byte{0xd1})
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: sourcePolicyID, Version: 1}
	for _, name := range []string{"scim_user_name", "scim_display_name"} {
		schema.Fields = append(schema.Fields, identity.FieldPolicy{Name: name, Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1})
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
	keys, err := keyring.New(map[string][]byte{sourceKeyID: bytes.Repeat([]byte{0xd5}, 32), "provider-custody": bytes.Repeat([]byte{0x94}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	native, err := scimpostgres.NewService(pool, scimpostgres.Config{Scope: input.Scope, ConnectionVersion: 1, Credential: credential, CredentialExpiresAt: input.Expiry, ActorID: directoryTestActor, PolicyID: sourcePolicyID, PolicyVersion: 1, ConfigurationID: "scim-directory-fixture-v1", Authorization: policy, AuthorityNamespace: directoryTestAuthority, GlobalAuthorityID: "organization-tests", Fields: fields, FieldSchema: schema, UserNameField: "scim_user_name", DisplayNameField: "scim_display_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query}, IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: sourceKeyID, Limits: scim.DefaultLimits(), BaseURL: "https://directory.example.test/scim/v2", MaximumDuration: 3 * time.Second}, keys)
	if err != nil {
		t.Fatal("recompose exact source without admission or initialization", err)
	}
	groups, err := scimpostgres.NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	ssoQuery := kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	x := directoryGroupApplyFixture{scope: input.Scope, groups: groups, groupID: input.Groups[0], userID: input.User, provider: providerEnableFixture{config: ssopg.ProviderServiceConfig{Clock: clock.System{}, MaximumDuration: 4 * time.Second, PolicyID: "sso-providers", PolicyVersion: 1,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x96}}, QueryPolicy: &ssoQuery, AdmissionPolicy: &ssoQuery}}}}
	service := directoryGroupInventoryInspector(t, x, pool, directoryGroupInventoryPageConfig(t, x, input.Groups))
	if input.Targeted {
		service = directoryGroupTargetedPreview(t, service)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	return service, directoryGroupInventoryCustodyOwner(t, service, crypto)
}

func TestNativeDirectoryGroupInventoryPageCustodyBudgetRetryDoesNotConsumeOrMutate(t *testing.T) {
	x := directoryGroupInventoryPageFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	other := directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, "CustodyGroupBudgetOther"), 201)
	generation := x.start(t)
	config := directoryGroupInventoryPageConfig(t, x, []string{x.groupID, other})
	service := directoryGroupInventoryInspector(t, x, f.pool, config)
	owner := directoryGroupInventoryCustodyOwner(t, service, x.provider.config.Envelope)
	request := directoryGroupInventoryRequest(generation)
	request.GroupBudget.Resources = 1
	request.UserBudget.Resources = 1
	request.MaximumEdges = 1
	budget := directoryGroupInventoryPageBudget(request)
	before := captureDirectoryDriftState(t, x, generation.ID)
	first, err := service.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || first.Complete {
		t.Fatal(err)
	}
	retained, err := owner.SealCursor(f.ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	foreign := directoryGroupInventoryInspector(t, x, f.pool, config)
	foreignOwner := directoryGroupInventoryCustodyOwner(t, foreign, x.provider.config.Envelope)
	if wire, err := foreignOwner.SealCursor(f.ctx, first.Next); !errors.Is(err, sso.ErrForbidden) || wire != nil {
		t.Fatal("foreign service sealed an in-process Group cursor", err)
	}
	for _, over := range []ssopg.DirectoryGroupInventoryDriftPageBudget{
		{GroupBudget: scim.SnapshotBudget{Resources: 1, Bytes: 1}, UserBudget: budget.UserBudget, MaximumEdges: 1},
		{GroupBudget: budget.GroupBudget, UserBudget: scim.SnapshotBudget{Resources: 1, Bytes: 1}, MaximumEdges: 1},
	} {
		if page, err := foreignOwner.Continue(f.ctx, retained, over); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("retained Group overflow disclosed a prefix or successor", err)
		}
	}
	page, err := foreignOwner.Continue(f.ctx, retained, budget)
	if err != nil || len(page.Memberships) != 1 || page.Epoch != first.Epoch {
		t.Fatal("overflow consumed or renewed original Group selection", err)
	}
	if retry, err := foreignOwner.Continue(f.ctx, retained, budget); err != nil || directoryGroupInventoryCustodyPageDigest(t, retry) != directoryGroupInventoryCustodyPageDigest(t, page) {
		t.Fatal("retained Group retry changed exact successor", err)
	}
	end, err := foreign.ContinueInventoryDriftPage(f.ctx, page.Next, budget)
	if err != nil || !end.Complete || len(end.Memberships) != 0 || end.Next != (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
		t.Fatal("original Group epoch failed to exhaust", err)
	}
	if wire, err := foreignOwner.SealCursor(f.ctx, end.Next); err == nil || wire != nil {
		t.Fatal("exhaustion created new Group custody", err)
	}
	if captureDirectoryDriftState(t, x, generation.ID) != before {
		t.Fatal("Group retention/retry changed grants,generation,commands,audit or events")
	}
}

func TestNativeDirectoryGroupInventoryPageCustodyDeniesChangedOriginalAuthority(t *testing.T) {
	for _, change := range []string{"foreign scope", "corruption", "source epoch", "source revocation", "authorization epoch", "inspection permission", "generation", "provider", "expiry"} {
		t.Run(change, func(t *testing.T) {
			x := directoryGroupInventoryPageFixture(t)
			f := x.provider.f
			directoryGroupInventoryActiveUser(t, x)
			other := directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, "CustodyGroupDeniedOther"), 201)
			generation := x.start(t)
			config := directoryGroupInventoryPageConfig(t, x, []string{x.groupID, other})
			authorize := directoryGroupInventoryPolicy(x)
			denied := false
			var deadline time.Time
			config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if denied {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				}
				evidence, err := authorize(ctx, d, epoch)
				if change == "expiry" && deadline.IsZero() {
					deadline = time.Now().Add(400 * time.Millisecond)
					evidence.ValidUntil = deadline
				}
				return evidence, err
			})
			service := directoryGroupInventoryInspector(t, x, f.pool, config)
			owner := directoryGroupInventoryCustodyOwner(t, service, x.provider.config.Envelope)
			request := directoryGroupInventoryRequest(generation)
			request.GroupBudget.Resources = 1
			request.UserBudget.Resources = 1
			request.MaximumEdges = 1
			page, err := service.ObserveInventoryDriftPage(f.ctx, request)
			if err != nil || page.Complete {
				t.Fatal(err)
			}
			retained, err := owner.SealCursor(f.ctx, page.Next)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(retained)
			switch change {
			case "foreign scope":
				otherScope := x
				otherScope.scope.ConnectionID = "foreign-group-connection"
				foreign := directoryGroupInventoryInspector(t, otherScope, f.pool, config)
				owner = directoryGroupInventoryCustodyOwner(t, foreign, x.provider.config.Envelope)
			case "corruption":
				retained[len(retained)/2] ^= 1
			case "source epoch":
				directoryGroupInventoryPageCreate(t, x, "CustodyGroupLaterSource")
			case "source revocation":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "authorization epoch":
				if _, err := authoritypg.AdvanceAuthority(f.ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: authorization.TenantID(x.scope.TenantID), PolicyNamespace: directoryTestAuthority, SubjectID: directoryTestActor}, 1, time.Second); err != nil {
					t.Fatal(err)
				}
			case "inspection permission":
				denied = true
			case "generation":
				if _, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID, ExpectedVersion: generation.Version, Key: directoryGenerationKey(t, "group-custody-cancel")}); err != nil {
					t.Fatal(err)
				}
			case "provider":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				select {
				case <-time.After(time.Until(deadline) + 10*time.Millisecond):
				case <-f.ctx.Done():
					t.Fatal("expiry fixture timed out")
				}
			}
			before := captureDirectoryDriftState(t, x, generation.ID)
			if result, err := owner.Continue(f.ctx, retained, directoryGroupInventoryPageBudget(request)); err == nil || !reflect.DeepEqual(result, ssopg.DirectoryGroupInventoryDriftPage{}) {
				t.Fatal("changed original Group custody disclosed preview or successor", err)
			}
			if captureDirectoryDriftState(t, x, generation.ID) != before {
				t.Fatal("denied retained Group preview changed protected state")
			}
		})
	}
}
