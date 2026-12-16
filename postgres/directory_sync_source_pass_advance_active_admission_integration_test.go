//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassAdvanceAdmitsTwoActiveUsersInOriginalPageOrder(t *testing.T) {
	j := newDirectorySourcePassActiveAdmissionJourney(t)
	f := j.fixture.provider.f
	before, err := j.fixture.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	frontier := directorySourcePassAdvanceFrontier(t, j, before)
	if frontier.Phase != "users-start" || len(frontier.Cursor) == 0 || len(frontier.Terminal) != 0 {
		t.Fatal("public Start did not retain the genuine sealed before-first User selector")
	}
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	page, err := j.config.Source.ReadSealedDirectoryUserInventoryStart(f.ctx, frontier.Cursor, budget)
	if err != nil || !page.Complete || len(page.Users) != 3 || page.Epoch.Revision != frontier.Epoch ||
		page.Epoch.ConnectionVersion != frontier.ConnectionVersion || page.Terminal == (scimpostgres.DirectoryUserInventoryTerminal{}) {
		t.Fatal("read the exact complete bounded first page retained by native Start", err)
	}
	var selected []scimpostgres.DirectoryUserInventoryEntry
	for _, entry := range page.Users {
		if entry.State != scimpostgres.DirectoryMembershipUserActive || entry.UserID == "" || entry.Revision == "" {
			t.Fatal("the positive admission page contains an ineligible or incomplete source row")
		}
		if entry.ResourceID == j.fixture.userID {
			continue
		}
		if entry.ResourceID != j.users[0] && entry.ResourceID != j.users[1] || entry.UserID != identity.UserID(entry.ResourceID) {
			t.Fatal("native page selected a subject outside its existing explicit User mapping")
		}
		attribution := captureDirectoryUserDriftState(t, j.fixture, before.ID, entry.ResourceID).attribution
		if attribution.Local || attribution.OtherSource || attribution.Membership.Member.Version != 0 ||
			attribution.Membership.Member.Active || attribution.Membership.ContributionActive || attribution.Membership.ContributionVersion != 0 {
			t.Fatal("positive admission requires genuinely absent membership, not takeover of a local incarnation")
		}
		selected = append(selected, entry)
	}
	if len(selected) != 2 || selected[0].ResourceID >= selected[1].ResourceID {
		t.Fatal("native first page did not retain two eligible Users in original source order")
	}
	local := captureDirectoryUserDriftState(t, j.fixture, before.ID, j.fixture.userID).attribution
	if !local.Local || !local.Membership.Member.Active || local.Membership.ContributionActive {
		t.Fatal("the independent local member is not a genuine unchanged no-adoption row")
	}
	reader, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ownerQuery := organization.CredentialAuthorityQuery{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID}
	owner, err := reader.ObserveCredentialAuthority(f.ctx, ownerQuery)
	if err != nil {
		t.Fatal(err)
	}
	var priorAdmissions int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2`,
		string(j.scope.TenantID), sso.DirectoryUserAdmissionOperation().OperationID).Scan(&priorAdmissions); err != nil || priorAdmissions != 0 {
		t.Fatal("positive fixture must not seed admission receipts before public Advance", err)
	}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: before.ID, ProviderID: before.Provider, ExpectedVersion: before.Version,
		UserBudget: budget, GroupBudget: budget, MaximumEdges: 50}
	result, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil {
		t.Fatal("public Advance did not admit the two genuinely absent mapped User memberships", err)
	}
	assertDirectorySourcePassAdvanceReceipt(t, result, before.ID, before.Version+1)
	after, err := j.fixture.sync.Status(f.ctx, before.ID)
	if err != nil || after.State != ssopg.DirectorySyncRunning || after.Version != before.Version+2 ||
		after.ReadCount != before.ReadCount+2 || after.AppliedCount != before.AppliedCount+2 || after.RejectedCount != before.RejectedCount {
		t.Fatal("positive User page did not settle exactly its two effectful original children", err)
	}
	// The native Organization successor chain, rather than journal sorting or
	// generated IDs, proves the effective child order under this page's Work.
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT c.result,e.directory_org_before::text,e.directory_org_after::text
 FROM identity.commands c JOIN organization.command_effects e
 ON e.command_id=translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_')
 WHERE c.tenant_id=$1 AND c.purpose=$2 AND c.state='committed'
 ORDER BY e.directory_org_before::numeric`, string(j.scope.TenantID), sso.DirectoryUserAdmissionOperation().OperationID)
	if err != nil {
		t.Fatal("read actual committed original children and native owner successors", err)
	}
	defer rows.Close()
	batch := sso.DirectoryDeltaBatch{TenantID: j.scope.TenantID, OrganizationID: j.scope.OrganizationID,
		ProviderID: before.Provider, ConnectionID: j.scope.ConnectionID, Generation: before.Number,
		MappingVersion: before.MappingVersion, PredecessorCheckpoint: before.Checkpoint}
	var receipts []sso.Completion
	for rows.Next() {
		var encoded []byte
		var predecessor, successor string
		if err := rows.Scan(&encoded, &predecessor, &successor); err != nil {
			t.Fatal(err)
		}
		index := len(receipts)
		if index >= len(selected) {
			t.Fatal("public Advance created an extra admission child")
		}
		entry := selected[index]
		var child identity.CommandResult
		if json.Unmarshal(encoded, &child) != nil || child.Validate() != nil || child.Outcome != identity.CommitOutcomeCommitted ||
			child.Binding.UserID != entry.UserID || child.Binding.ActorID != directoryTestActor ||
			child.Binding.ActorKind != authorization.SubjectServiceAccount || child.Binding.TenantID != j.scope.TenantID ||
			child.Binding.OperationID != sso.DirectoryUserAdmissionOperation().OperationID || child.Feature == nil ||
			child.Feature.BeforeVersion != 0 || child.Feature.AfterVersion != 1 ||
			predecessor != strconv.FormatUint(owner.Version+uint64(index), 10) || successor != strconv.FormatUint(owner.Version+uint64(index)+1, 10) {
			t.Fatal("admission lost its exact mapped subject, native authority or original source order")
		}
		delta, err := sso.NewDirectoryUserAdmissionDelta(child.Binding.CommandID, entry.ResourceID, string(entry.Revision))
		if err != nil {
			t.Fatal(err)
		}
		batch.Deltas = append(batch.Deltas, delta)
		receipts = append(receipts, child)
	}
	if rows.Err() != nil || len(receipts) != 2 || receipts[0].Binding.CommandID == receipts[1].Binding.CommandID {
		t.Fatal("positive page omitted or duplicated an original typed User child", rows.Err())
	}
	rows.Close()
	mapped, err := j.config.Mapping.MapDirectoryMixedDelta(batch)
	if err != nil || len(mapped.Children) != 2 {
		t.Fatal("committed originals are not selected by the existing explicit User mapping", err)
	}
	original, err := sso.NewDirectoryApplyResult(batch, receipts)
	if err != nil || original.Checkpoint == ([32]byte{}) || after.Checkpoint != original.Checkpoint {
		t.Fatal("settlement checkpoint did not commit to the exact original ordered source revisions and children", err)
	}
	var commands, audits, events, grants int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2),
 (SELECT count(*) FROM audit.records WHERE action=$2 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.membership_changed.v1'),
 (SELECT count(*) FROM organization.directory_membership_grants WHERE resource_id IN ($3,$4) AND active)`,
		string(j.scope.TenantID), sso.DirectoryUserAdmissionOperation().OperationID, j.users[0], j.users[1]).Scan(&commands, &audits, &events, &grants)
	if err != nil || commands != 2 || audits != 2 || events != 2 || grants != 2 {
		t.Fatal("positive page omitted or duplicated an original admission command, grant or protected effect", err)
	}
	for _, entry := range selected {
		attribution := captureDirectoryUserDriftState(t, j.fixture, before.ID, entry.ResourceID).attribution
		if attribution.Local || attribution.OtherSource || !attribution.Membership.Member.Active ||
			attribution.Membership.Member.Role != organization.RoleMember || attribution.Membership.Member.Version != 1 ||
			!attribution.Membership.ContributionActive || attribution.Membership.ContributionVersion != 1 {
			t.Fatal("positive User admission did not create its exact source-only ordinary membership")
		}
	}
	localAfter := captureDirectoryUserDriftState(t, j.fixture, before.ID, j.fixture.userID).attribution
	if localAfter.Membership != local.Membership || localAfter.Local != local.Local || localAfter.OtherSource != local.OtherSource {
		t.Fatal("positive page adopted or changed its independent Local-only member")
	}
	next := directorySourcePassAdvanceFrontier(t, j, after)
	if next.Phase != "groups-start" || len(next.Cursor) != 0 || len(next.Terminal) == 0 ||
		next.ConnectionVersion != frontier.ConnectionVersion || next.Epoch != frontier.Epoch || !next.ValidUntil.Equal(frontier.ValidUntil) {
		t.Fatal("positive User settlement did not retain its exact original epoch and cutoff in the terminal successor")
	}
	currentOwner, err := reader.ObserveCredentialAuthority(f.ctx, ownerQuery)
	// Native addDirectoryMember advances the aggregate once per new member;
	// RequireDirectoryMembershipEffect fences the unchanged credential version.
	if err != nil || currentOwner.Version != owner.Version+2 || currentOwner.CredentialVersion != owner.CredentialVersion {
		t.Fatal("positive page changed the organization outside its two original effective admissions", err)
	}
	if localAfter.OrganizationVersion != currentOwner.Version || localAfter.CredentialVersion != currentOwner.CredentialVersion {
		t.Fatal("Local-only attribution did not report the same legitimate aggregate and credential generations")
	}
	stable := captureDirectoryMixedDriftState(t, j)
	replay, err := retainedPendingMixedWorker(t, j, j.scope, j.config).AdvanceSourcePassPage(f.ctx, request)
	if err != nil || !reflect.DeepEqual(replay, result) {
		t.Fatal("reconstructed positive-page retry did not recover its exact original Advance", err)
	}
	assertDirectoryMixedDriftUnchanged(t, j, stable)
}

func newDirectorySourcePassActiveAdmissionJourney(t *testing.T) directoryMixedJourney {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{
		Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 693}).Load(t.Context())
	if err != nil || len(history) == 0 {
		t.Fatal("load the native source epoch expansion", err)
	}
	// This fixture creates two real active SCIM Users and an explicit mapper,
	// but does not execute its caller-created User deltas or create memberships.
	j := newDirectoryMixedJourney(t, migrationList(history[len(history)-1:]))
	f := j.fixture.provider.f
	installRetainedMixedCustody(t, j)
	installDirectorySourcePassFinishFixtureSchema(t, j)
	local, err := j.fixture.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: j.fixture.bearer, ResourceID: j.fixture.userID})
	if err != nil || local.Status != 200 {
		t.Fatal(err)
	}
	setDiscoveredSourceActive(t, discoveredWithdrawalJourney{directoryMixedJourney: j}, j.fixture.userID, local.ETag, true)
	if _, err := j.fixture.sync.CancelExact(f.ctx, j.generation.ID, j.generation.Version); err != nil {
		t.Fatal("close only the untouched ordinary setup generation", err)
	}
	selected, err := j.fixture.sync.WithSCIMSourcePass(j.config.Source)
	if err != nil {
		t.Fatal(err)
	}
	started, err := selected.Start(f.ctx, directorySelectedStartRequest(t, j.fixture, "advance-active-user-admission"))
	if err != nil || started.Completion.Validate() != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted ||
		started.Generation.State != ssopg.DirectorySyncRunning || started.Generation.ID == j.generation.ID {
		t.Fatal("public Start did not create the exact sealed first-page admission generation", err)
	}
	j.generation = started.Generation
	policy := directorySourcePassAdvancePolicy{prior: j.config.Authorization, tenant: j.scope.TenantID, generation: j.generation.ID}
	j.config.Authorization = policy
	j.config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
		decision, err := policy.Decide(ctx, d)
		return ssopg.ProviderUpdateAuthorizationEvidence{Context: d, Decision: decision, ActorAuthorizationVersion: epoch,
			ValidUntil: d.Request.Environment.Time.Add(5 * time.Second)}, err
	})
	return j
}
