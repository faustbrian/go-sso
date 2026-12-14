//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectoryMixedDiscoveredWithdrawalAdoptsAndResumesOriginal(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		name := "explicit-inactive"
		if deleted {
			name = "explicit-tombstone"
		}
		t.Run(name, func(t *testing.T) {
			j, revision := newDiscoveredWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			worker := discoveredWithdrawalWorker(t, j, f.pool, j.config)
			before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			assertDiscoveredWithdrawalRefused(t, worker, f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrDirectoryReconciliation)
			assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
			withdrawDiscoveredSource(t, j, revision, deleted)
			before = captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			local := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
			other := captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[1]).attribution
			budget := discoveredWithdrawalBudget()
			budget.Resources = 1
			assertDiscoveredWithdrawalRefused(t, worker, f.ctx, j.generation.Provider, budget, sso.ErrDirectoryReconciliation)
			assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
			adoptInterruptedDiscoveredWithdrawal(t, j)
			pending := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			if pending.generation.State != ssopg.DirectorySyncReconciling || pending.generation.Version != before.generation.Version+1 ||
				pending.generation.Checkpoint != before.generation.Checkpoint || pending.generation.ReadCount != before.generation.ReadCount ||
				pending.attribution != before.attribution || pending.commands != before.commands || pending.claims != before.claims ||
				pending.audits != before.audits || pending.events != before.events {
				t.Fatal("adoption must retain the original before any child journal, membership effect or checkpoint progress")
			}
			original := retainedDiscoveredWithdrawalDigest(t, j)
			loss, fault := providerLossPool(t, f, "UPDATE organization.directory_membership_grants")
			losing := discoveredWithdrawalWorker(t, j, loss, j.config)
			uncertain, err := losing.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
			var outcome identity.CommitOutcome
			if len(uncertain.ChildOutcomes) == 1 {
				outcome = uncertain.ChildOutcomes[0].Outcome
			}
			t.Logf("lost child acknowledgment: seen=%t lost=%t outcomes=%d outcome=%d checkpoint=%t", fault.seen.Load(), fault.lost.Load(), len(uncertain.ChildOutcomes), outcome, uncertain.Checkpoint != ([32]byte{}))
			if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(uncertain.ChildOutcomes) != 1 ||
				outcome != identity.CommitOutcomeUnknown || uncertain.ChildOutcomes[0].Validate() != nil || uncertain.Checkpoint != ([32]byte{}) ||
				uncertain.ChildOutcomes[0].Binding.UserID != identity.UserID(j.target) || uncertain.ChildOutcomes[0].Binding.OperationID != sso.DirectoryUserDeprovisionOperation().OperationID ||
				retainedDiscoveredWithdrawalDigest(t, j) != original {
				t.Fatalf("lost child acknowledgment must return the exact unresolved original and no successor: error=%T", err)
			}
			committed := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			if committed.generation != pending.generation || committed.attribution.Membership.ContributionActive || committed.commands != before.commands+1 || committed.claims != before.claims+1 {
				t.Fatal("lost acknowledgment must leave exactly one committed original and an unsettled generation")
			}
			var originalChild string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT translate(rtrim(encode(command_id,'base64'),'='),'+/','-_') FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND state='committed'`, string(x.scope.TenantID), sso.DirectoryUserDeprovisionOperation().OperationID).Scan(&originalChild); err != nil {
				t.Fatal("observe the sole original committed withdrawal identity without opening custody", err)
			}
			if string(uncertain.ChildOutcomes[0].Binding.CommandID) != originalChild {
				t.Fatal("the unresolved result was not the actual original committed child")
			}
			fresh := discoveredWithdrawalWorker(t, j, f.pool, j.config)
			result, err := fresh.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
			if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
				string(result.ChildOutcomes[0].Binding.CommandID) != originalChild ||
				result.ChildOutcomes[0].Binding.OperationID != sso.DirectoryUserDeprovisionOperation().OperationID ||
				result.ChildOutcomes[0].Binding.UserID != identity.UserID(j.target) || result.Checkpoint == ([32]byte{}) || result.Checkpoint == before.generation.Checkpoint {
				t.Fatal("a rebuilt owner did not resume and settle the sole discovered withdrawal", err)
			}
			after := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			if after.generation.State != ssopg.DirectorySyncRunning || after.generation.Version != before.generation.Version+2 ||
				after.generation.ReadCount != before.generation.ReadCount+1 || after.generation.AppliedCount != before.generation.AppliedCount+1 ||
				after.attribution.Membership.ContributionActive || after.attribution.Local || after.attribution.Membership.Member.Active ||
				after.commands != before.commands+1 || after.claims != before.claims+1 {
				t.Fatal("withdrawal retained the revoked source access, repeated original work or counted an unresolved prefix")
			}
			localAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, x.userID).attribution
			otherAfter := captureDirectoryUserDriftState(t, x, j.generation.ID, j.users[1]).attribution
			if !localAfter.Local || localAfter.Membership != local.Membership || otherAfter.Membership != other.Membership || !otherAfter.Membership.ContributionActive {
				t.Fatal("withdrawal changed the independent local member or another retained source User's membership")
			}
			var globalActive, wiped bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT status='active' FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$3`,
				string(x.scope.TenantID), j.target, string(j.generation.ID)).Scan(&globalActive, &wiped); err != nil || !globalActive || !wiped {
				t.Fatal("settlement changed global identity or retained confidential settled input", err)
			}
			assertDiscoveredWithdrawalRefused(t, fresh, f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrDirectoryReconciliation)
			assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, after)
		})
	}
}

func TestNativeDirectoryMixedDiscoveredWithdrawalRefusesChangedOriginalAndSiblingMapping(t *testing.T) {
	for _, variant := range []string{"changed-source", "sibling-mapping", "current-permission"} {
		t.Run(variant, func(t *testing.T) {
			j, revision := newDiscoveredWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			inactive := withdrawDiscoveredSource(t, j, revision, false)
			adoptInterruptedDiscoveredWithdrawal(t, j)
			original := retainedDiscoveredWithdrawalDigest(t, j)
			config := j.config
			switch variant {
			case "changed-source":
				setDiscoveredSourceActive(t, j, j.target, inactive, true)
				setDiscoveredSourceActive(t, j, j.users[1], j.revisions[1], false)
			case "sibling-mapping":
				members := []scimorganization.DirectoryMemberUserMapping{{MemberID: j.target, UserID: identity.UserID(j.users[1])}}
				users, err := scimorganization.NewDirectoryUserMapper(scimorganization.DirectoryUserMappingConfig{
					TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider,
					ConnectionID: x.scope.ConnectionID, MappingVersion: 1, Members: members, AllowWithdrawal: true})
				if err != nil {
					t.Fatal(err)
				}
				groups, err := scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
					TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: j.generation.Provider,
					ConnectionID: x.scope.ConnectionID, MappingVersion: 1, Members: members,
					Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groupID, TeamID: directoryTestTeam}}})
				if err != nil {
					t.Fatal(err)
				}
				config.Mapping, err = scimorganization.NewDirectoryMixedMapper(scimorganization.DirectoryMixedMappingConfig{Users: users, Groups: groups})
				if err != nil {
					t.Fatal(err)
				}
			case "current-permission":
				config.ApplyAuthorization = directoryGroupPolicy(func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
					return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
				})
			}
			before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			worker := discoveredWithdrawalWorker(t, j, f.pool, config)
			result, err := worker.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
			if err == nil || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || retainedDiscoveredWithdrawalDigest(t, j) != original {
				t.Fatal("an adopted original was rebound, substituted or executed despite changed authority", err)
			}
			assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
		})
	}
}

func TestNativeDirectoryMixedDiscoveredWithdrawalCancelUnstartedReleasesGeneration(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	adoptInterruptedDiscoveredWithdrawal(t, j)
	current, err := x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.sync.CancelExact(f.ctx, current.ID, current.Version); err != nil {
		t.Fatal("cancel the genuine adopted original before any child journal exists", err)
	}
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	worker := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	assertDiscoveredWithdrawalRefused(t, worker, f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrDirectoryReconciliation)
	after := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	if after.generation.State != ssopg.DirectorySyncCanceled || after.generation.Version != before.generation.Version+1 ||
		after.generation.Checkpoint != before.generation.Checkpoint || after.generation.ReadCount != before.generation.ReadCount ||
		after.generation.AppliedCount != before.generation.AppliedCount || after.generation.RejectedCount != before.generation.RejectedCount ||
		after.attribution != before.attribution || after.commands != before.commands || after.claims != before.claims || after.audits != before.audits || after.events != before.events {
		t.Fatal("cancellation must close the exact unstarted adoption without a child, checkpoint or protected effect")
	}
	var wiped bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$1`,
		string(j.generation.ID)).Scan(&wiped); err != nil || !wiped {
		t.Fatal("unstarted cancellation must wipe the existing confidential pending custody", err)
	}
	assertDiscoveredWithdrawalRefused(t, worker, f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrForbidden)
	replacement, err := x.sync.Start(f.ctx, ssopg.DirectorySyncStartRequest{ProviderID: j.generation.Provider, ProviderVersion: x.providerVersion,
		MappingVersion: 1, Mode: ssopg.DirectorySyncApply, Key: directoryGenerationKey(t, "discovered-withdrawal-after-unstarted-cancel")})
	if err != nil || replacement.Completion.Outcome != identity.CommitOutcomeCommitted || replacement.Generation.ID == j.generation.ID ||
		replacement.Generation.State != ssopg.DirectorySyncRunning || replacement.Generation.Number != j.generation.Number+1 {
		t.Fatal("the terminal cancellation must release the exact native open-generation slot for a genuine replacement", err)
	}
}

func TestNativeDirectoryMixedDiscoveredWithdrawalCancelPreservesStartedUnknown(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	adoptInterruptedDiscoveredWithdrawal(t, j)
	pool, fault := providerLossPool(t, f, "UPDATE organization.directory_membership_grants")
	fault.beforeCommit.Store(true)
	interrupted := discoveredWithdrawalWorker(t, j, pool, j.config)
	result, err := interrupted.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || len(result.ChildOutcomes) != 1 ||
		result.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown || result.Checkpoint != ([32]byte{}) {
		t.Fatal("the real started child must remain unknown after withholding its commit", err)
	}
	current, err := x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.sync.CancelExact(f.ctx, current.ID, current.Version); err != nil {
		t.Fatal(err)
	}
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	original := retainedDiscoveredWithdrawalDigest(t, j)
	fresh := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	observed, err := fresh.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if !errors.Is(err, sso.ErrDirectoryReconciliation) || observed.Checkpoint != ([32]byte{}) || retainedDiscoveredWithdrawalDigest(t, j) != original {
		t.Fatal("a started unknown original must not be discarded as an unstarted cancellation", err)
	}
	assertDirectoryUserDriftUnchanged(t, x, j.generation.ID, j.target, before)
}

func TestNativeDirectoryMixedDiscoveredWithdrawalDoesNotChangeLegacySingleConflict(t *testing.T) {
	j, revision := newDiscoveredWithdrawalJourney(t)
	x, f := j.fixture, j.fixture.provider.f
	withdrawDiscoveredSource(t, j, revision, false)
	adoptInterruptedDiscoveredWithdrawal(t, j)
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	legacy := discoveredWithdrawalWorker(t, j, f.pool, j.config)
	if result, err := legacy.ResumePendingGeneration(f.ctx, j.generation.Provider); err == nil || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("the unselected legacy single-child continuation lost its existing conflict", err)
	}
	after := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	if after.generation != before.generation || after.attribution != before.attribution || after.active != before.active || after.events != before.events {
		t.Fatal("legacy single-child conflict changed membership, generation or outbox effects")
	}
	assertDiscoveredWithdrawalRefused(t, j.worker(t, f.pool), f.ctx, j.generation.Provider, discoveredWithdrawalBudget(), sso.ErrInvalidInput)
}

func TestNativeDirectoryMixedDiscoveredWithdrawalOnlyRecoversAtomicLegacySingle(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "running"
		if canceled {
			name = "canceled-committed-prefix"
		}
		t.Run(name, func(t *testing.T) {
			j, revision := newDiscoveredWithdrawalJourney(t)
			x, f := j.fixture, j.fixture.provider.f
			inactive := withdrawDiscoveredSource(t, j, revision, false)
			original := commandID(t)
			delta, err := sso.NewDirectoryUserDeprovisionDelta(original, j.target, string(inactive), sso.DirectoryUserInactive)
			if err != nil {
				t.Fatal(err)
			}
			request := j.request
			request.PredecessorCheckpoint, request.Deltas = j.generation.Checkpoint, []sso.DirectoryDelta{delta}
			pool, fault := providerLossPool(t, f, "UPDATE organization.directory_membership_grants")
			legacy := discoveredWithdrawalWorker(t, j, pool, j.config)
			if result, err := legacy.ApplyGeneration(f.ctx, request); !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) ||
				len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeUnknown ||
				result.ChildOutcomes[0].Binding.CommandID != original || result.ChildOutcomes[0].Validate() != nil || result.Checkpoint != ([32]byte{}) {
				t.Fatal("retain a genuine caller-created single child through lost commit acknowledgment", err)
			}
			pending, err := x.sync.Status(f.ctx, j.generation.ID)
			if err != nil || pending.State != ssopg.DirectorySyncReconciling {
				t.Fatal("the legacy child did not atomically retain its original", err)
			}
			if canceled {
				if _, err := x.sync.CancelExact(f.ctx, pending.ID, pending.Version); err != nil {
					t.Fatal(err)
				}
			}
			before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			if before.attribution.Membership.ContributionActive {
				t.Fatal("a committed legacy hold must already contain the original withdrawal effect")
			}
			fresh := discoveredWithdrawalWorker(t, j, f.pool, j.config)
			result, err := fresh.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
			if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Binding.CommandID != original || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("the discovery entrypoint did not recover only the exact existing legacy committed receipt", err)
			}
			after := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
			if after.attribution != before.attribution || after.commands != before.commands || after.claims != before.claims || after.audits != before.audits || after.events != before.events {
				t.Fatal("legacy recovery executed a new child, changed membership or duplicated audit/outbox effects")
			}
			if canceled && after.generation.State != ssopg.DirectorySyncCanceled {
				t.Fatal("legacy committed-prefix recovery revived the canceled generation")
			}
		})
	}
}

type discoveredWithdrawalJourney struct {
	directoryMixedJourney
	target string
}

func newDiscoveredWithdrawalJourney(t *testing.T) (discoveredWithdrawalJourney, scim.Version) {
	t.Helper()
	j := discoveredWithdrawalJourney{directoryMixedJourney: newDirectoryMixedJourney(t)}
	j.target = j.users[0]
	installRetainedMixedCustody(t, j.directoryMixedJourney)
	x, f := j.fixture, j.fixture.provider.f
	current, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: x.bearer, ResourceID: j.target})
	if err != nil || current.Status != 200 {
		t.Fatal("read the genuine directory-only source identity", err)
	}
	revision := current.ETag
	request := j.request
	request.Deltas = request.Deltas[:2]
	mapped := j.batch
	mapped.Deltas = request.Deltas
	if _, err := j.config.Mapping.MapDirectoryMixedDelta(mapped); err != nil {
		t.Fatal("the setup admission must already be selected by the real mixed mapping", err)
	}
	observation, err := x.groups.ObserveDirectorySource(f.ctx, x.scope)
	if err != nil {
		t.Fatal("the setup admission requires current native source authority", err)
	}
	states, err := x.groups.ReadDirectoryUserStates(f.ctx, observation, []scimpostgres.DirectoryUserTarget{{ResourceID: j.target, UserID: identity.UserID(j.target)}})
	if err != nil || len(states) != 1 || states[0].State != scimpostgres.DirectoryMembershipUserActive || states[0].Revision != revision {
		t.Fatal("the setup admission requires exact native active revision and local link", err)
	}
	if result, err := j.worker(t, f.pool).ApplyGeneration(f.ctx, request); err != nil || len(result.ChildOutcomes) != 2 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || result.ChildOutcomes[1].Outcome != identity.CommitOutcomeCommitted {
		var records int
		if lookupErr := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2`, string(x.scope.TenantID), sso.DirectoryUserAdmissionOperation().OperationID).Scan(&records); lookupErr != nil {
			t.Fatal("observe setup journal presence without reading original material", lookupErr)
		}
		t.Fatalf("admit the genuine directory-only Users through the original mixed profile: error=%T outcomes=%d journals=%d", err, len(result.ChildOutcomes), records)
	}
	j.generation, err = x.sync.Status(f.ctx, j.generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := captureDirectoryUserDriftState(t, x, j.generation.ID, j.target)
	if before.attribution.Local || !before.attribution.Membership.ContributionActive || !before.attribution.Membership.Member.Active {
		t.Fatal("withdrawal fixture requires a genuine directory-owned incarnation, not adoption of local-only membership")
	}
	return j, revision
}

func setDiscoveredSourceActive(t *testing.T, j discoveredWithdrawalJourney, resource string, revision scim.Version, active bool) scim.Version {
	t.Helper()
	x, f := j.fixture, j.fixture.provider.f
	value := "false"
	if active {
		value = "true"
	}
	response, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: x.bearer, ResourceID: resource, IfMatch: revision, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":` + value + `}]}`)})
	if err != nil || response.Status != 200 {
		t.Fatal("change only the explicit native source activity", err)
	}
	return response.ETag
}

func withdrawDiscoveredSource(t *testing.T, j discoveredWithdrawalJourney, revision scim.Version, deleted bool) scim.Version {
	t.Helper()
	if !deleted {
		return setDiscoveredSourceActive(t, j, j.target, revision, false)
	}
	x, f := j.fixture, j.fixture.provider.f
	response, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: x.bearer, ResourceID: j.target, IfMatch: revision})
	if err != nil || response.Status != 204 {
		t.Fatal("retain the genuine explicit source tombstone", err)
	}
	return response.ETag
}

func discoveredWithdrawalWorker(t *testing.T, j discoveredWithdrawalJourney, pool *database.Pool, config ssopg.DirectorySyncMixedConfig) *ssopg.DirectoryMixedSyncService {
	t.Helper()
	p := j.fixture.provider
	worker, err := ssopg.NewRetainedDirectoryMixedSyncService(pool, j.scope, config, p.config.Envelope, p.config.KeyReference)
	if err != nil {
		t.Fatal("compose the existing retained native owner", err)
	}
	return worker
}

func adoptInterruptedDiscoveredWithdrawal(t *testing.T, j discoveredWithdrawalJourney) {
	t.Helper()
	f := j.fixture.provider.f
	pool, fault := providerLossPool(t, f, "pending_original=$11")
	worker := discoveredWithdrawalWorker(t, j, pool, j.config)
	result, err := worker.ApplyDiscoveredWithdrawal(f.ctx, j.generation.Provider, discoveredWithdrawalBudget())
	if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("lose acknowledgment of genuine durable adoption before child effects", err)
	}
}

func retainedDiscoveredWithdrawalDigest(t *testing.T, j discoveredWithdrawalJourney) string {
	t.Helper()
	var digest string
	if err := j.fixture.provider.f.pool.Raw().QueryRow(j.fixture.provider.f.ctx, `SELECT encode(sha256(pending_original),'hex')
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1 AND pending_batch IS NOT NULL AND pending_original IS NOT NULL`, string(j.generation.ID)).Scan(&digest); err != nil || len(digest) != 64 {
		t.Fatal("observe only the retained original ciphertext digest", err)
	}
	return digest
}

func discoveredWithdrawalBudget() scim.SnapshotBudget {
	return scim.SnapshotBudget{Resources: 4, Bytes: scim.DefaultLimits().SnapshotBytes}
}

func assertDiscoveredWithdrawalRefused(t *testing.T, worker *ssopg.DirectoryMixedSyncService, ctx context.Context, provider sso.ProviderID, budget scim.SnapshotBudget, want error) {
	t.Helper()
	if result, err := worker.ApplyDiscoveredWithdrawal(ctx, provider, budget); !errors.Is(err, want) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("discovery refusal disclosed a prefix or successor", err)
	}
}
