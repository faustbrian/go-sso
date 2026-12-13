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
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type directoryUserInventoryCustodyProcessInput struct {
	Database string
	Scope    scim.Scope
	Expiry   time.Time
	Retained []byte
	Budget   scim.SnapshotBudget
}

func directoryUserInventoryCustodyOwner(t *testing.T, service *ssopg.DirectoryUserSyncService, crypto *envelope.Service) *ssopg.DirectoryUserInventoryDriftPageCustody {
	t.Helper()
	owner, err := ssopg.NewDirectoryUserInventoryDriftPageCustody(service, crypto, "provider-custody")
	if err != nil {
		t.Fatal("select read-only User-preview custody", err)
	}
	return owner
}

func directoryUserInventoryCustodyPageDigest(t *testing.T, page ssopg.DirectoryUserInventoryDriftPage) [32]byte {
	t.Helper()
	type source scimpostgres.DirectoryUserInventoryEntry
	type drift ssopg.DirectoryUserDrift
	type entry struct {
		Source source
		Drift  drift
	}
	projection := struct {
		Users             []entry
		Scope             scim.Scope
		ConnectionVersion uint64
		Epoch             uint64
		Complete, Next    bool
	}{Scope: page.Epoch.Scope, ConnectionVersion: page.Epoch.ConnectionVersion, Epoch: page.Epoch.Revision,
		Complete: page.Complete, Next: page.Next != (ssopg.DirectoryUserInventoryDriftPageCursor{})}
	for _, user := range page.Users {
		projection.Users = append(projection.Users, entry{Source: source(user.Source), Drift: drift(user.Drift)})
	}
	wire, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(wire)
}

func TestNativeDirectoryUserInventoryPageCustodyRestartsRealPostgresReadOnly(t *testing.T) {
	const child = "SSO_USER_INVENTORY_CUSTODY_PG_CHILD"
	if os.Getenv(child) == "1" {
		var input directoryUserInventoryCustodyProcessInput
		if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
			t.Fatal(err)
		}
		service, owner := directoryUserInventoryCustodyProcessOwner(t, input)
		page, err := owner.Continue(t.Context(), input.Retained, input.Budget)
		if err != nil || len(page.Users) != 1 || page.Complete || page.Next == (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
			t.Fatal("new process could not continue the original User preview", err)
		}
		next, err := owner.SealCursor(t.Context(), page.Next)
		if err != nil {
			t.Fatal("new process could not retain its genuine native successor", err)
		}
		defer clear(next)
		tail, err := owner.Continue(t.Context(), next, input.Budget)
		if err != nil || len(tail.Users) != 1 || tail.Epoch != page.Epoch {
			t.Fatal("retained successor changed the original native source epoch", err)
		}
		inProcess, err := service.ContinueInventoryDriftPage(t.Context(), page.Next, input.Budget)
		if err != nil || directoryUserInventoryCustodyPageDigest(t, inProcess) != directoryUserInventoryCustodyPageDigest(t, tail) {
			t.Fatal("restored preview lost ordinary read-only cursor semantics", err)
		}
		fmt.Printf("user-preview:%x:%x\n", directoryUserInventoryCustodyPageDigest(t, page), directoryUserInventoryCustodyPageDigest(t, tail))
		return
	}
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	directoryUserInventoryPageCreate(t, x, "CustodyUserSecond")
	directoryUserInventoryPageCreate(t, x, "CustodyUserThird")
	directoryUserInventoryPageActivate(t, x)
	generation := x.start(t)
	service := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	owner := directoryUserInventoryCustodyOwner(t, service, x.provider.config.Envelope)
	request := directoryUserInventoryDriftRequest(generation)
	request.Budget.Resources = 1
	before := captureDirectoryUserInventoryDriftState(t, x)
	first, err := service.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || len(first.Users) != 1 || first.Complete {
		t.Fatal("read the genuine original native User preview", err)
	}
	retained, err := owner.SealCursor(f.ctx, first.Next)
	if err != nil || len(retained) == 0 {
		t.Fatal("retain the genuine original User cursor", err)
	}
	defer clear(retained)
	want, err := service.ContinueInventoryDriftPage(f.ctx, first.Next, request.Budget)
	if err != nil {
		t.Fatal(err)
	}
	wantTail, err := service.ContinueInventoryDriftPage(f.ctx, want.Next, request.Budget)
	if err != nil {
		t.Fatal(err)
	}
	var expiry time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT expires_at FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&expiry); err != nil {
		t.Fatal("read the exact disposable deployment configuration for restart", err)
	}
	// The native fixture originally configures this expiry in UTC. Restore
	// that exact representation: pgx scans timestamptz into Local, while SCIM
	// config.go includes the timestamp's JSON representation in its profile.
	input, err := json.Marshal(directoryUserInventoryCustodyProcessInput{Database: f.database, Scope: x.scope,
		Expiry: expiry.UTC(), Retained: retained, Budget: request.Budget})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	command := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestNativeDirectoryUserInventoryPageCustodyRestartsRealPostgresReadOnly$")
	command.Env = append(os.Environ(), child+"=1")
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	wantMarker := fmt.Sprintf("user-preview:%x:%x\n", directoryUserInventoryCustodyPageDigest(t, want), directoryUserInventoryCustodyPageDigest(t, wantTail))
	if err != nil || !bytes.Contains(output, []byte(wantMarker)) {
		t.Fatal("real process restart changed the original User keyset, epoch or attribution", err, string(output))
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("restarted User preview changed resources, grants, generation, commands, audits or events")
	}
}

// Recompose the same disposable deployment, not a fresh source admission. No
// connection initialization, epoch capture, provider control plane or Apply is
// invoked here. Fixture key material is the existing local test key material.
func directoryUserInventoryCustodyProcessOwner(t *testing.T, input directoryUserInventoryCustodyProcessInput) (*ssopg.DirectoryUserSyncService, *ssopg.DirectoryUserInventoryDriftPageCustody) {
	t.Helper()
	dsn := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN")
	parsed, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || !strings.HasPrefix(input.Database, "organization_test_") || parsed.Host != "127.0.0.1" {
		t.Fatal("explicit disposable loopback organization fixture required")
	}
	pool, err := database.Connect(t.Context(), database.Config{DSN: dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = input.Database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close restarted native preview pool", err)
		}
	})
	const sourcePolicyID, sourceKeyID = "scim-directory-fixture", "scim-directory-envelope"
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(input.Scope.TenantID) &&
			d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig(sourcePolicyID, [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := scimpostgres.NewConfiguredCredential("directory-credential",
		authentication.NewBearerCredential("isolated-scim-directory-fixture-credential-with-entropy"), [32]byte{0xd1})
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: sourcePolicyID, Version: 1}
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
		},
		ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{sourceKeyID: bytes.Repeat([]byte{0xd5}, 32), "provider-custody": bytes.Repeat([]byte{0x94}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	native, err := scimpostgres.NewService(pool, scimpostgres.Config{
		Scope: input.Scope, ConnectionVersion: 1, Credential: credential, CredentialExpiresAt: input.Expiry,
		ActorID: directoryTestActor, PolicyID: sourcePolicyID, PolicyVersion: 1, ConfigurationID: "scim-directory-fixture-v1", Authorization: policy,
		AuthorityNamespace: directoryTestAuthority, GlobalAuthorityID: "organization-tests", Fields: fields, FieldSchema: schema,
		UserNameField: "scim_user_name", DisplayNameField: "scim_display_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query},
		IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: sourceKeyID, Limits: scim.DefaultLimits(), BaseURL: "https://directory.example.test/scim/v2", MaximumDuration: 3 * time.Second,
	}, keys)
	if err != nil {
		t.Fatal("recompose the identical source without admission or initialization", err)
	}
	groups, err := scimpostgres.NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	ssoQuery := kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	x := directoryGroupApplyFixture{scope: input.Scope, groups: groups, provider: providerEnableFixture{config: ssopg.ProviderServiceConfig{
		Clock: clock.System{}, MaximumDuration: 4 * time.Second, PolicyID: "sso-providers", PolicyVersion: 1,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x96}}, QueryPolicy: &ssoQuery, AdmissionPolicy: &ssoQuery},
	}}}
	service := directoryUserInventoryInspector(t, x, pool, directoryUserInventoryInspectionPolicy(x))
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	return service, directoryUserInventoryCustodyOwner(t, service, crypto)
}

func TestNativeDirectoryUserInventoryPageCustodyDeniesChangedOriginalAuthority(t *testing.T) {
	for _, change := range []string{"foreign scope", "corruption", "source epoch", "source revocation", "authorization epoch", "inspection permission", "generation", "provider", "expiry"} {
		t.Run(change, func(t *testing.T) {
			x := directoryUserInventoryPageFixture(t)
			f := x.provider.f
			directoryUserInventoryPageCreate(t, x, "CustodyDeniedSecond")
			generation := x.start(t)
			authorize := directoryUserInventoryInspectionPolicy(x)
			denied := false
			var deadline time.Time
			policy := directoryUserPolicy(func(ctx context.Context, decision authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				if denied {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				}
				evidence, err := authorize(ctx, decision, epoch)
				if change == "expiry" && deadline.IsZero() {
					deadline = time.Now().Add(400 * time.Millisecond)
					evidence.ValidUntil = deadline
				}
				return evidence, err
			})
			service := directoryUserInventoryInspector(t, x, f.pool, policy)
			owner := directoryUserInventoryCustodyOwner(t, service, x.provider.config.Envelope)
			request := directoryUserInventoryDriftRequest(generation)
			request.Budget.Resources = 1
			page, err := service.ObserveInventoryDriftPage(f.ctx, request)
			if err != nil || page.Complete {
				t.Fatal("admit the genuine original User preview", err)
			}
			retained, err := owner.SealCursor(f.ctx, page.Next)
			if err != nil {
				t.Fatal("seal the genuine original User preview", err)
			}
			defer clear(retained)
			switch change {
			case "foreign scope":
				other := x
				other.scope.ConnectionID = "foreign-connection"
				foreign := directoryUserInventoryInspector(t, other, f.pool, directoryUserInventoryInspectionPolicy(other))
				owner = directoryUserInventoryCustodyOwner(t, foreign, x.provider.config.Envelope)
			case "corruption":
				retained[len(retained)/2] ^= 1
			case "source epoch":
				directoryUserInventoryPageCreate(t, x, "CustodyLaterSourceCommit")
			case "source revocation":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "authorization epoch":
				if _, err := authoritypg.AdvanceAuthority(f.ctx, f.pool.Raw(), authoritypg.AuthorityScope{
					TenantID: authorization.TenantID(x.scope.TenantID), PolicyNamespace: directoryTestAuthority, SubjectID: directoryTestActor,
				}, 1, time.Second); err != nil {
					t.Fatal(err)
				}
			case "inspection permission":
				denied = true
			case "generation":
				if _, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID,
					ExpectedVersion: generation.Version, Key: directoryGenerationKey(t, "custody-cancel")}); err != nil {
					t.Fatal(err)
				}
			case "provider":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				<-time.After(time.Until(deadline) + 10*time.Millisecond)
			}
			before := captureDirectoryUserInventoryDriftState(t, x)
			got, err := owner.Continue(f.ctx, retained, request.Budget)
			if err == nil || !reflect.DeepEqual(got, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("changed or expired original custody disclosed a User page or successor", err)
			}
			if change == "corruption" || change == "foreign scope" || change == "authorization epoch" || change == "inspection permission" || change == "expiry" {
				if !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("expected bounded original-custody denial", err)
				}
			}
			if captureDirectoryUserInventoryDriftState(t, x) != before {
				t.Fatal("denied retained User preview changed protected native state")
			}
		})
	}
}

func TestNativeDirectoryUserInventoryPageCustodyBudgetRetryDoesNotConsumeOrMutate(t *testing.T) {
	x := directoryUserInventoryPageFixture(t)
	f := x.provider.f
	directoryUserInventoryPageCreate(t, x, "CustodyBudgetSecond")
	generation := x.start(t)
	service := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	owner := directoryUserInventoryCustodyOwner(t, service, x.provider.config.Envelope)
	request := directoryUserInventoryDriftRequest(generation)
	request.Budget.Resources = 1
	before := captureDirectoryUserInventoryDriftState(t, x)
	first, err := service.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil || first.Complete {
		t.Fatal(err)
	}
	retained, err := owner.SealCursor(f.ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	foreign := directoryUserInventoryInspector(t, x, f.pool, directoryUserInventoryInspectionPolicy(x))
	foreignOwner := directoryUserInventoryCustodyOwner(t, foreign, x.provider.config.Envelope)
	if wire, err := foreignOwner.SealCursor(f.ctx, first.Next); !errors.Is(err, sso.ErrForbidden) || wire != nil {
		t.Fatal("another service instance sealed an ordinary in-process cursor", err)
	}
	tooSmall := request.Budget
	tooSmall.Bytes = 1
	if page, err := foreignOwner.Continue(f.ctx, retained, tooSmall); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
		t.Fatal("overflow disclosed a prefix, epoch or successor", err)
	}
	page, err := foreignOwner.Continue(f.ctx, retained, request.Budget)
	if err != nil || len(page.Users) != 1 || page.Epoch != first.Epoch {
		t.Fatal("overflow consumed or renewed the retained original selection", err)
	}
	if retry, err := foreignOwner.Continue(f.ctx, retained, request.Budget); err != nil || directoryUserInventoryCustodyPageDigest(t, retry) != directoryUserInventoryCustodyPageDigest(t, page) {
		t.Fatal("read-only retry changed the exact successor", err)
	}
	end, err := foreign.ContinueInventoryDriftPage(f.ctx, page.Next, request.Budget)
	if err != nil || !end.Complete || len(end.Users) != 0 || end.Next != (ssopg.DirectoryUserInventoryDriftPageCursor{}) {
		t.Fatal("original epoch did not exhaust without another successor", err)
	}
	if wire, err := foreignOwner.SealCursor(f.ctx, end.Next); err == nil || wire != nil {
		t.Fatal("exhaustion created new continuation custody", err)
	}
	if captureDirectoryUserInventoryDriftState(t, x) != before {
		t.Fatal("budget retries, retained reads or exhaustion changed protected state")
	}
}
