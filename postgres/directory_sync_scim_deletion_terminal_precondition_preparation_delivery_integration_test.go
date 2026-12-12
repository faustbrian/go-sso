//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySyncSCIMDeletionTerminalPreconditionPreparationDelivery(t *testing.T) {
	x := newManagedDirectoryDeletionFixtureWithProfile(t, managedDirectoryDeletionProfile{externalIDs: true})
	f := x.provider.f
	installDirectoryDeletionTerminalPreparationHistory(t, x)
	var err error
	x.managed, err = x.managed.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		if ctx.Err() != nil || client.ID != directoryTestActor || client.TenantID != x.scope.TenantID {
			t.Error("conditional PATCH lost its original managed provisioning principal")
			return scim.NewError(503, "")
		}
		return nil
	}
	read := scim.Request{Operation: scim.UserGet, Credential: x.created.Bearer, ResourceID: x.userID}
	before, err := x.managed.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID, read)
	if err != nil || before.Status != 200 || before.ETag == "" {
		t.Fatal("read the real target before the ordinary competing conditional PATCH requests", err)
	}
	request := scim.Request{Operation: scim.UserPatch, Credential: x.created.Bearer, ResourceID: x.userID,
		IfMatch: before.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"ManagedDirectoryTerminalCandidate"}]}`)}
	loser, barrier := directoryDeletionTerminalPreparationWriter(t, x)
	type patchOutcome struct {
		response scim.Response
		err      error
	}
	result := make(chan patchOutcome, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		response, err := loser.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, request, admit)
		result <- patchOutcome{response, err}
	}()
	t.Cleanup(func() {
		barrier.resume()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the bounded competing PATCH invocation did not stop")
		}
	})
	select {
	case <-barrier.reached:
	case <-done:
		t.Fatal("the native conditional PATCH finished before retaining its preparation")
	case <-time.After(2 * time.Second):
		t.Fatal("the native conditional PATCH did not reach its bounded command boundary")
	}
	var originalText string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT translate(rtrim(encode(command_id,'base64'),'='),'+/','-_')
 FROM identity.request_key_mappings WHERE tenant_id=$1 AND route_id=$2 AND method='PATCH'
 AND scim_preparation_organization_id=$3 AND scim_preparation_provider_id=$4 AND scim_preparation_connection_id=$5
 AND request_preparation_ciphertext IS NOT NULL`, string(x.scope.TenantID), string(scim.UserPatch),
		string(x.scope.OrganizationID), x.scope.ProviderID, x.scope.ConnectionID).Scan(&originalText); err != nil {
		t.Fatal("observe the genuine original retained preparation before either successor", err)
	}
	original, err := identity.ParseCommandID(originalText)
	if err != nil {
		t.Fatal(err)
	}
	competing := request
	competing.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"ManagedDirectoryTerminalWinner"}]}`)
	winner, err := x.managed.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, competing, admit)
	if err != nil || winner.Status != 200 || winner.ETag == "" || winner.ETag == before.ETag {
		t.Fatal("the ordinary competing conditional PATCH did not commit its winning successor", err)
	}
	barrier.resume()
	select {
	case outcome := <-result:
		assertDirectoryDeletionTerminalPreparationDenial(t, outcome.response, outcome.err, 412)
	case <-time.After(4 * time.Second):
		t.Fatal("the original conditional PATCH did not return its bounded native precondition result")
	}
	originalReceipt := directoryDeletionTerminalPreparationReceipt(t, x, original)
	defer clear(originalReceipt)
	response, err := x.managed.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, request, admit)
	assertDirectoryDeletionTerminalPreparationDenial(t, response, err, 412)
	current, err := x.managed.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID, read)
	if err != nil || current.Status != winner.Status || current.ETag != winner.ETag || !bytes.Equal(current.Body, winner.Body) {
		t.Fatal("original 412 replay changed the real winning successor", err)
	}

	deletion := pendingDirectoryDeletion(t, x)
	service := directoryDeletionTerminalPreparationCheckpoints(t, x, deletion)
	var actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.actor_id FROM scim.connection_delete_cascades d
 JOIN audit.identity_command_bindings b ON b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
 JOIN audit.records r ON r.record_id=b.event_id AND r.tenant_id=d.tenant_id
 WHERE d.cascade_id=$1 AND d.generation=$2 AND r.action='identity.scim.delete_connection' AND r.outcome=1`,
		string(deletion.CascadeID), deletion.Generation).Scan(&actor); err != nil || actor == "" {
		t.Fatal("retain the genuine deletion administrator for exact independent policies", err)
	}
	privacyRevision := uint64(0)
	privacyState := scimpostgres.ConnectionDeletionHoldHeld
	privacy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return directoryDeletionVerifierPolicyScope(d, deletion, actor) && d.Request.Action == scimpostgres.ConnectionDeletionPrivacyAdministrator &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(privacyRevision, 10)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-state", string(privacyState)) &&
			directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-reason", "retention-review")
	})
	service, err = service.WithConnectionDeletionHoldDecisions(privacy)
	if err != nil {
		t.Fatal(err)
	}
	recordHold := func(key string) scimpostgres.ConnectionDeletionHoldResult {
		t.Helper()
		hold, err := service.RecordConnectionDeletionHold(f.ctx, x.admin, scimpostgres.ConnectionDeletionHoldRequest{
			Scope: deletion, ExpectedRevision: privacyRevision, State: privacyState,
			AuthorityRef: "directory-terminal-preparation-review", ReasonCode: "retention-review",
		}, directoryGenerationKey(t, key))
		if err != nil || hold.Revision != privacyRevision+1 || hold.State != privacyState {
			t.Fatal("record the exact native privacy decision", err)
		}
		return hold
	}
	held := recordHold("directory-terminal-preparation-held")
	selectOwner := func(revision uint64, terminal bool) *scimpostgres.ManagedConnectionService {
		t.Helper()
		policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
			return directoryDeletionVerifierPolicyScope(d, deletion, actor) &&
				d.Request.Action == scimpostgres.ConnectionDeletionStandalonePreparationDispositionPermission &&
				directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(revision, 10)) &&
				directoryDeletionVerifierPolicyAttribute(d.Request.Resource.Attributes, "scim.material", "standalone-patch-preparation")
		})
		selected, err := service.WithUnstartedStandalonePatchPreparationRetirement()
		if err == nil {
			selected, err = selected.WithConnectionDeletionStandalonePreparationDisposition(policy)
		}
		if err == nil && terminal {
			selected, err = selected.WithTerminalPreconditionStandalonePatchPreparationDisposition()
		}
		if err != nil {
			t.Fatal("select the exact independent native preparation profile", err)
		}
		return selected
	}
	heldOwner := selectOwner(held.Revision, true)
	pageScope := scimpostgres.ConnectionDeletionStandalonePreparationInventoryScope{Inventory: deletion, HoldRevision: held.Revision}
	disposal := scimpostgres.ConnectionDeletionStandalonePreparationRequest{Scope: deletion, HoldRevision: held.Revision, OriginalCommandID: original}
	heldState := directoryDeletionTerminalPreparationState(t, x, original, false)
	heldCustody := directoryDeletionTerminalPreparationState(t, x, original, true)
	originalInput := directoryDeletionTerminalPreparationInputDigest(t, x, original)
	page, err := heldOwner.ObserveConnectionDeletionStandalonePreparations(f.ctx, pageScope, "", 1)
	if !errors.As(err, new(identity.ForbiddenError)) || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" ||
		directoryDeletionTerminalPreparationState(t, x, original, false) != heldState {
		t.Fatal("held observation disclosed preparation identities or wrote native state", err)
	}
	denied, err := heldOwner.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, disposal,
		directoryGenerationKey(t, "directory-terminal-preparation-refuse-held"))
	if !errors.As(err, new(identity.ConflictError)) || denied != (scimpostgres.ConnectionDeletionStandalonePreparationResult{}) ||
		directoryDeletionTerminalPreparationState(t, x, original, true) != heldCustody ||
		directoryDeletionTerminalPreparationInputDigest(t, x, original) != originalInput {
		t.Fatal("held disposition changed original custody, membership, sibling or pending cascade", err)
	}
	privacyRevision, privacyState = held.Revision, scimpostgres.ConnectionDeletionHoldClear
	clearHold := recordHold("directory-terminal-preparation-clear")
	pageScope.HoldRevision, disposal.HoldRevision = clearHold.Revision, clearHold.Revision
	prior, selected := selectOwner(clearHold.Revision, false), selectOwner(clearHold.Revision, true)
	beforeDisposition := directoryDeletionTerminalPreparationState(t, x, original, true)
	beforeObservation := directoryDeletionTerminalPreparationState(t, x, original, false)
	var discovered []identity.CommandID
	var after identity.CommandID
	for range 3 {
		page, err := selected.ObserveConnectionDeletionStandalonePreparations(f.ctx, pageScope, after, 1)
		if err != nil || len(page.OriginalCommandIDs) > 1 || (page.NextAfter != "" && (len(page.OriginalCommandIDs) != 1 || page.NextAfter != page.OriginalCommandIDs[0])) {
			t.Fatal("native preparation discovery lost its bounded exclusive continuation", err)
		}
		discovered = append(discovered, page.OriginalCommandIDs...)
		if page.NextAfter == "" {
			break
		}
		after = page.NextAfter
	}
	if len(discovered) != 2 || discovered[0] == discovered[1] || !slices.Contains(discovered, original) ||
		directoryDeletionTerminalPreparationState(t, x, original, false) != beforeObservation {
		t.Fatal("bounded discovery did not retain only the genuine winner and original precondition preparation without writes")
	}
	denied, err = prior.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, disposal,
		directoryGenerationKey(t, "directory-terminal-preparation-not-selected"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (scimpostgres.ConnectionDeletionStandalonePreparationResult{}) ||
		directoryDeletionTerminalPreparationState(t, x, original, true) != beforeDisposition ||
		directoryDeletionTerminalPreparationInputDigest(t, x, original) != originalInput {
		t.Fatal("selecting a terminal copy broadened the prior unstarted-only disposition", err)
	}
	key := directoryGenerationKey(t, "directory-terminal-preparation-dispose-original")
	disposed, err := selected.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, disposal, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == original || disposed.OriginalCommandID != original || disposed.HoldRevision != clearHold.Revision {
		t.Fatal("dispose only the exact discovered original terminal precondition preparation", err)
	}
	assertDirectoryDeletionStandalonePreparationEffects(t, x, disposed)
	if directoryDeletionTerminalPreparationState(t, x, original, true) != beforeDisposition ||
		!bytes.Equal(directoryDeletionTerminalPreparationReceipt(t, x, original), originalReceipt) {
		t.Fatal("terminal disposal changed original typed receipt, claim, plan, winner, membership, sibling or pending cascade")
	}
	remaining := append([]identity.CommandID(nil), discovered...)
	remaining = slices.DeleteFunc(remaining, func(id identity.CommandID) bool { return id == original })
	page, err = selected.ObserveConnectionDeletionStandalonePreparations(f.ctx, pageScope, "", 1)
	if err != nil || !slices.Equal(page.OriginalCommandIDs, remaining) || page.NextAfter != "" {
		t.Fatal("exact retirement removed or hid the winning successor's retained preparation", err)
	}
	stable := directoryDeletionTerminalPreparationState(t, x, original, false)
	for range 2 {
		reconstructed := selectOwner(clearHold.Revision, true)
		replayed, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(f.ctx, x.admin, disposal, key)
		if err != nil || replayed != disposed || directoryDeletionTerminalPreparationState(t, x, original, false) != stable {
			t.Fatal("exact disposal retry changed the original native receipt or repeated effects", err)
		}
		assertDirectoryDeletionStandalonePreparationEffects(t, x, disposed)
	}
	response, err = selected.ExecuteManagedAdmittedPatch(f.ctx, x.scope.TenantID, request, admit)
	assertDirectoryDeletionTerminalPreparationDenial(t, response, err, 401)
	response, err = selected.ExecuteManagedProvisioning(f.ctx, x.scope.TenantID, scim.Request{Operation: scim.UserList, Credential: x.sibling.Bearer})
	if err != nil || response.Status != 200 || directoryDeletionTerminalPreparationState(t, x, original, false) != stable {
		t.Fatal("target preparation retirement changed the live sibling's original bearer or retained native state", err)
	}
	assertDirectoryDeletionAcknowledgementOwnerPending(t, x)
}

func installDirectoryDeletionTerminalPreparationHistory(t *testing.T, x managedDirectoryDeletionFixture) {
	t.Helper()
	f := x.provider.f
	history, err := (kernel.SCIMStandaloneUnstartedPreparationMigrationSource{
		Base: kernel.SCIMStandalonePreparationProvenanceMigrationSource{
			Base:    kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: f.history, Version: 719, ValidationVersion: 720},
			Version: 721, ValidationVersion: 722, IndexVersion: 723,
		}, Version: 724, ValidationVersion: 725,
	}).Load(f.ctx)
	if err != nil || len(history) < 7 {
		t.Fatal("load the native disposition, provenance and unstarted preparation predecessors", err)
	}
	for _, step := range history[len(history)-7:] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the exact native standalone preparation predecessors", err)
		}
	}
	terminal, err := (kernel.SCIMStandaloneTerminalPreconditionPreparationMigrationSource{
		Base: kernel.SCIMStandaloneUnstartedPreparationMigrationSource{
			Base: kernel.SCIMStandalonePreparationProvenanceMigrationSource{
				Base:    kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: f.history, Version: 719, ValidationVersion: 720},
				Version: 721, ValidationVersion: 722, IndexVersion: 723,
			}, Version: 724, ValidationVersion: 725,
		}, Version: 727,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := (scimpostgres.ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 726}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(guard, terminal[len(terminal)-1]) {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the additive managed and terminal precondition preparation guards", err)
		}
	}
}

func directoryDeletionTerminalPreparationCheckpoints(t *testing.T, x managedDirectoryDeletionFixture,
	deletion scimpostgres.ConnectionDeletionBulkScope,
) *scimpostgres.ManagedConnectionService {
	t.Helper()
	f := x.provider.f
	installDirectoryDeletionAcknowledgementSchema(t, x)
	ssoSteps, err := (scimpostgres.ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 701}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range ssoSteps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the native SSO checkpoint before its organization acknowledgement consumer", err)
		}
	}
	installDirectoryDeletionOrganizationSchema(t, x)
	for _, source := range []migrations.Source{
		scimpostgres.ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 707},
		scimpostgres.ConnectionDeletionHoldDecisionMigrationSource{Version: 708},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the native checkpoint and hold prerequisites", err)
			}
		}
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x82, 0xb3})
	if err != nil {
		t.Fatal(err)
	}
	producer, err := x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	retired, err := producer.AcknowledgeSCIMDeletionDirectorySource(f.ctx, deletion, directoryGenerationKey(t, "directory-terminal-preparation-retire-source"))
	if err != nil || !retired.Acknowledgement.Valid() {
		t.Fatal("retire the genuine SSO-managed source through its actual owner", err)
	}
	service, err := x.managed.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, x.admin, deletion, retired.Acknowledgement,
		directoryGenerationKey(t, "directory-terminal-preparation-accept-source")); err != nil {
		t.Fatal("accept the real SSO retirement proof", err)
	}
	service, err = service.WithConnectionDeletionOrganizationAcknowledgements(7, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key})
	if err != nil {
		t.Fatal(err)
	}
	progress, err := service.RunConnectionDeletionBulkProgress(f.ctx, x.admin, scimpostgres.ConnectionDeletionBulkProgressScope{Inventory: deletion},
		directoryGenerationKey(t, "directory-terminal-preparation-bulk-prefix"))
	if err != nil || !progress.Exhausted || progress.BlockedOn != "" {
		t.Fatal("observe the genuine exhausted native Bulk prefix", err)
	}
	if _, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, x.admin, deletion,
		directoryGenerationKey(t, "directory-terminal-preparation-preserve-organization")); err != nil {
		t.Fatal("acknowledge actual local organization preservation", err)
	}
	service, err = service.WithConnectionDeletionAuditAcknowledgements(7, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, x.admin, scimpostgres.ConnectionDeletionAuditScope(deletion),
		directoryGenerationKey(t, "directory-terminal-preparation-preserve-audit")); err != nil {
		t.Fatal("acknowledge the actual original protected audit", err)
	}
	return service
}

func assertDirectoryDeletionTerminalPreparationDenial(t *testing.T, response scim.Response, err error, status int) {
	t.Helper()
	var denied *scim.Error
	if !errors.As(err, &denied) || denied.StatusCode() != status || response.Status != 0 || len(response.Body) != 0 || response.ETag != "" || response.Location != "" {
		t.Fatalf("expected the original redacted native %d result", status)
	}
}

func directoryDeletionTerminalPreparationReceipt(t *testing.T, x managedDirectoryDeletionFixture, original identity.CommandID) []byte {
	t.Helper()
	var body []byte
	var exact bool
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT c.result,
 c.state='aborted' AND c.terminal_class='conflict' AND c.result_version=1 AND c.command_plan IS NOT NULL
 AND c.purpose=$2 AND NOT i.retired AND i.scim_preparation_retired_by IS NULL
 AND (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id)=1
 AND (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=c.command_id)=0
 FROM identity.commands c JOIN identity.identity_command_id_claims i USING(command_id,tenant_id,purpose)
 WHERE c.command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(original), string(scim.UserPatch)).Scan(&body, &exact); err != nil || !exact {
		t.Fatal("retain the actual terminal native precondition receipt, live claim, plan, failure audit and no success event", err)
	}
	var receipt struct {
		identity.CommandResult
		FeatureFailure kernel.FeatureFailureCode `json:",omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		t.Fatal("decode the actual original typed native precondition result", err)
	}
	canonical, err := json.Marshal(receipt)
	defer clear(canonical)
	if err != nil || !bytes.Equal(body, canonical) || receipt.Validate() != nil || receipt.Binding.CommandID != original ||
		receipt.Binding.TenantID != x.scope.TenantID || receipt.Binding.UserID != identity.UserID(x.userID) ||
		receipt.Binding.ActorID != directoryTestActor || receipt.Binding.ActorKind != authorization.SubjectServiceAccount ||
		receipt.Binding.RecordID != x.userID || receipt.Binding.OperationID != string(scim.UserPatch) ||
		receipt.Binding.CorrelationID != string(original) || receipt.Outcome != identity.CommitOutcomeNotCommitted ||
		receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 0 ||
		receipt.FeatureFailure != kernel.FeatureFailurePrecondition {
		t.Fatal("the retained original no longer means the understood native 412 precondition noncommit")
	}
	return body
}

func directoryDeletionTerminalPreparationState(t *testing.T, x managedDirectoryDeletionFixture, original identity.CommandID, omitDisposition bool) string {
	t.Helper()
	var digest string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `WITH omitted AS (
 SELECT command_id FROM identity.commands WHERE $2 AND purpose='identity.scim.connection-delete.dispose-standalone-preparation')
 SELECT encode(sha256(convert_to(jsonb_build_object(
 'mappings',(SELECT jsonb_agg(CASE WHEN $2 AND k.command_id=decode(translate($1,'-_','+/')||'==','base64')
 THEN to_jsonb(k)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'] ELSE to_jsonb(k) END ORDER BY command_id)
 FROM identity.request_key_mappings k WHERE NOT EXISTS(SELECT 1 FROM omitted o WHERE o.command_id=k.command_id)),
 'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.request_key_aliases a),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c WHERE NOT EXISTS(SELECT 1 FROM omitted o WHERE o.command_id=c.command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c WHERE NOT EXISTS(SELECT 1 FROM omitted o WHERE o.command_id=c.command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a WHERE NOT EXISTS(
 SELECT 1 FROM audit.identity_command_bindings b JOIN omitted o ON o.command_id=b.command_id WHERE b.event_id=a.record_id)),
 'audit_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM audit.identity_command_bindings b WHERE NOT EXISTS(SELECT 1 FROM omitted o WHERE o.command_id=b.command_id)),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e WHERE NOT EXISTS(
 SELECT 1 FROM public.identity_outbox_bindings b JOIN omitted o ON o.command_id=b.command_id WHERE b.effect_id=e.id)),
 'event_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b WHERE NOT EXISTS(SELECT 1 FROM omitted o WHERE o.command_id=b.command_id)),
 'kernel_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM scim.groups g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.managed_connections c),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connection_delete_cascades c),
 'holds',(SELECT jsonb_agg(to_jsonb(h) ORDER BY to_jsonb(h)::text) FROM scim.connection_delete_hold_decisions h),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'team_memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.team_memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_team_grants g),
 'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text) FROM sso_providers.providers p),
 'sso_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM scim.connection_delete_sso_acknowledgements a),
 'organization_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM scim.connection_delete_organization_acknowledgements a),
 'audit_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM scim.connection_delete_audit_acknowledgements a)
 )::text,'UTF8')),'hex')`, string(original), omitDisposition).Scan(&digest); err != nil {
		t.Fatal("observe only database-side custody and local-state digests without disclosing retained material", err)
	}
	return digest
}

func directoryDeletionTerminalPreparationInputDigest(t *testing.T, x managedDirectoryDeletionFixture, original identity.CommandID) string {
	t.Helper()
	var digest string
	if err := x.provider.f.pool.Raw().QueryRow(x.provider.f.ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
 encode(sha256(request_preparation_identity),'hex'),encode(sha256(request_preparation_ciphertext),'hex'),
 encode(sha256(request_preparation_erased_by),'hex'))::text,'UTF8')),'hex')
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(original)).Scan(&digest); err != nil {
		t.Fatal("observe the exact original retained preparation commitment, input and operator marker digests", err)
	}
	return digest
}

type directoryTerminalPreparationBarrier struct {
	reached, released chan struct{}
	selected          atomic.Bool
	once              sync.Once
}

func (b *directoryTerminalPreparationBarrier) resume() { b.once.Do(func() { close(b.released) }) }

type directoryTerminalPreparationConn struct {
	net.Conn
	barrier *directoryTerminalPreparationBarrier
}

func (c *directoryTerminalPreparationConn) Write(wire []byte) (int, error) {
	// The native journal reserves after durable request preparation (identity/
	// postgres/journal.go). Delay only this test call; forward every original
	// byte unchanged so the normal competing PATCH decides the real CAS result.
	if bytes.Contains(wire, []byte("INSERT INTO identity.commands(")) && c.barrier.selected.CompareAndSwap(false, true) {
		close(c.barrier.reached)
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-c.barrier.released:
		case <-timer.C:
			return 0, context.DeadlineExceeded
		}
	}
	return c.Conn.Write(wire)
}

func directoryDeletionTerminalPreparationWriter(t *testing.T, x managedDirectoryDeletionFixture) (*scimpostgres.ManagedConnectionService, *directoryTerminalPreparationBarrier) {
	t.Helper()
	f := x.provider.f
	barrier := &directoryTerminalPreparationBarrier{reached: make(chan struct{}), released: make(chan struct{})}
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = f.database
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &directoryTerminalPreparationConn{Conn: conn, barrier: barrier}, nil
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		barrier.resume()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("close the task-owned competing PATCH pool", err)
		}
	})
	service, err := directoryDeletionTerminalPreparationClient(t, x, pool).WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	return service, barrier
}

func directoryDeletionTerminalPreparationClient(t *testing.T, x managedDirectoryDeletionFixture, pool *database.Pool) *scimpostgres.ManagedConnectionService {
	t.Helper()
	f := x.provider.f
	// Match newManagedDirectoryDeletionSource's native settings. That fixture
	// already initialized this actor; a second client must use, not reinitialize,
	// its existing authority. Native request and Work checks remain unchanged.
	policy := directoryServicePolicy(func(d authorization.DecisionContext) bool {
		return d.Request.Tenant == authorization.TenantID(x.admin.TenantID) &&
			(d.Request.Subject.Kind == authorization.SubjectUser || d.Request.Subject.Kind == authorization.SubjectServiceAccount && d.Request.Subject.ID == directoryTestActor)
	})
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 1}
	requestKeys, err := kernel.NewRequestKeyConfig("managed-directory", [32]byte{0xcf}, query)
	if err != nil {
		t.Fatal(err)
	}
	schema := identity.AttributeSchema{ID: "managed-directory", Version: 1, Fields: []identity.FieldPolicy{{Name: "scim_user_name",
		Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone,
		InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem,
		Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1}}}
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
	keys, err := keyring.New(map[string][]byte{"managed-directory-envelope": bytes.Repeat([]byte{0xd5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	provisioning := scimpostgres.Config{ActorID: directoryTestActor, PolicyID: "managed-directory", PolicyVersion: 1,
		ConfigurationID: "managed-directory-v1", Authorization: policy, AuthorityNamespace: f.profile.PolicyNamespace,
		GlobalAuthorityID: f.profile.GlobalAuthorityID, Fields: fields, FieldSchema: schema, UserNameField: "scim_user_name", RequestKeys: requestKeys,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {0xd3}}, QueryPolicy: &query, AdmissionPolicy: &query},
		IntentKey: [32]byte{0xd4}, ActiveEnvelopeKeyID: "managed-directory-envelope", Limits: scim.DefaultLimits(),
		BaseURL: "https://directory.example.test/scim/v2", MaximumDuration: 3 * time.Second}
	service, err := scimpostgres.NewManagedConnectionService(pool, scimpostgres.ManagedConnectionServiceConfig{
		Sessions: f.sessions, Authorization: policy, PolicyVersion: 1, MaximumDuration: 3 * time.Second, CursorKey: [32]byte{0x78}, Limits: scim.DefaultLimits(),
		Writes: &scimpostgres.ManagedConnectionWriteConfig{SessionStorage: sessionpg.Config{Schema: "organization_sessions", MaximumDuration: time.Second},
			Provisioning: provisioning, Keyring: keys, CredentialKey: [32]byte{0x79}, CredentialLifetime: time.Hour}})
	if err != nil {
		t.Fatal("compose a second real managed client under the already-established native authority", err)
	}
	return service
}
