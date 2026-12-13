//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func directoryGroupInventoryPageFixture(t *testing.T) directoryGroupApplyFixture {
	t.Helper()
	base := scimpostgres.GroupsMigrationSource{Base: scimpostgres.UsersMigrationSource{Base: scimpostgres.MigrationSource{Version: 681}, Version: 682}, Version: 683}
	history, err := (scimpostgres.DirectorySourceEpochMigrationSource{Base: base, Version: 688}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return newDirectoryGroupApplyFixture(t, migrationList(history[len(history)-1:]))
}

func directoryGroupInventoryPageCreate(t *testing.T, x directoryGroupApplyFixture, name string) scim.Response {
	t.Helper()
	response, err := x.groups.Execute(x.provider.f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: x.bearer, IdempotencyKey: name, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + name + `","members":[{"type":"User","value":"` + x.userID + `"}]}`)})
	if err != nil {
		t.Fatal("create genuine mapped Group page candidate", err)
	}
	return response
}

func directoryGroupInventoryPageConfig(t *testing.T, x directoryGroupApplyFixture, ids []string) ssopg.DirectorySyncGroupEdgesConfig {
	t.Helper()
	config := x.workerConfig(t)
	groups := make([]scimorganization.DirectoryGroupTeamMapping, 0, len(ids))
	for _, id := range ids {
		groups = append(groups, scimorganization.DirectoryGroupTeamMapping{GroupID: id, TeamID: directoryTestTeam})
	}
	var err error
	config.Mapping, err = scimorganization.NewDirectoryMapper(scimorganization.DirectoryMappingConfig{
		TenantID: x.scope.TenantID, OrganizationID: x.scope.OrganizationID, ProviderID: sso.ProviderID(x.scope.ProviderID), ConnectionID: x.scope.ConnectionID, MappingVersion: 1,
		Groups: groups, Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: x.userID, UserID: identity.UserID(x.userID)}}})
	if err != nil {
		t.Fatal(err)
	}
	config.ApplyAuthorization = directoryGroupInventoryPolicy(x)
	return config
}

func directoryGroupInventoryPageBudget(request ssopg.DirectoryGroupInventoryDriftRequest) ssopg.DirectoryGroupInventoryDriftPageBudget {
	return ssopg.DirectoryGroupInventoryDriftPageBudget{GroupBudget: request.GroupBudget, UserBudget: request.UserBudget, MaximumEdges: request.MaximumEdges}
}

func TestNativeDirectoryGroupInventoryDriftPageTraversesMappedGroupsWithoutEffects(t *testing.T) {
	for _, mode := range []ssopg.DirectorySyncMode{ssopg.DirectorySyncApply, ssopg.DirectorySyncDryRun} {
		t.Run(string(mode), func(t *testing.T) {
			x := directoryGroupInventoryPageFixture(t)
			f := x.provider.f
			directoryGroupInventoryActiveUser(t, x)
			ids := []string{x.groupID}
			for i := range 2 {
				ids = append(ids, directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, fmt.Sprintf("PagedMappedGroup%d", i)), 201))
			}
			slices.Sort(ids)
			config := directoryGroupInventoryPageConfig(t, x, ids)
			started, err := x.sync.Start(f.ctx, ssopg.DirectorySyncStartRequest{ProviderID: sso.ProviderID(x.scope.ProviderID), ProviderVersion: x.providerVersion, MappingVersion: 1, Mode: mode, Key: directoryGenerationKey(t, "group-page-preview-"+string(mode))})
			if err != nil {
				t.Fatal(err)
			}
			generation := started.Generation
			reads := 0
			tracer := directoryBatchDriftProjectionTrace{read: func(context.Context, pgx.TraceQueryStartData) { reads++ }}
			inspector := directoryGroupInventoryTracedInspector(t, x, config, tracer)
			request := directoryGroupInventoryRequest(generation)
			request.GroupBudget.Resources, request.UserBudget.Resources, request.MaximumEdges = 1, 1, 1
			before := captureDirectoryDriftState(t, x, generation.ID)
			if old, err := inspector.ObserveInventoryDrift(f.ctx, request); err != nil || old.Complete || old.Memberships != nil {
				t.Fatal("legacy whole-inventory guard changed", err)
			}
			page, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
			if err != nil || page.Complete || len(page.Memberships) != 1 || page.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
				t.Fatal("first bounded positive Group page", err)
			}
			epoch := page.Epoch
			var gotIDs []string
			for count := 0; ; count++ {
				if count > 3 || page.Epoch != epoch || len(page.Memberships) > 1 {
					t.Fatal("paged preview lost exact bounded source progress")
				}
				for _, entry := range page.Memberships {
					gotIDs = append(gotIDs, entry.GroupID)
					if entry.Disposition != ssopg.DirectoryGroupInventoryMapped || entry.MemberResourceID != x.userID || entry.User.UserID != identity.UserID(x.userID) || entry.TeamID != directoryTestTeam || entry.Drift != (scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftMissingSourceGrant, LocalGrant: true}) {
						t.Fatal("page lost exact mapping, current attribution or independent grant")
					}
				}
				if page.Complete {
					if page.Next != (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
						t.Fatal("exhausted Group preview issued successor")
					}
					break
				}
				cursor := page.Next
				page, err = inspector.ContinueInventoryDriftPage(f.ctx, cursor, directoryGroupInventoryPageBudget(request))
				if err != nil {
					t.Fatal("continue original positive Group preview", err)
				}
				if replay, err := inspector.ContinueInventoryDriftPage(f.ctx, cursor, directoryGroupInventoryPageBudget(request)); err != nil || !reflect.DeepEqual(replay, page) {
					t.Fatal("read-only Group cursor replay changed or consumed selection", err)
				}
			}
			if !slices.Equal(gotIDs, ids) || reads != 10 || captureDirectoryDriftState(t, x, generation.ID) != before {
				t.Fatal("preview skipped/reordered Groups, exceeded exact attribution passes or changed effects", reads)
			}
			if mode == ssopg.DirectorySyncApply {
				applyConfig := x.workerConfig(t)
				applyConfig.Mapping = config.Mapping
				worker, err := x.sync.WithGroupEdges(applyConfig)
				if err != nil {
					t.Fatal(err)
				}
				batch := x.batch(t, generation, sso.DirectoryMembershipAdd)
				if _, err := worker.Apply(f.ctx, generation.ID, batch); err != nil {
					t.Fatal("ordinary explicit Apply control", err)
				}
				status, err := x.sync.Status(f.ctx, generation.ID)
				if err != nil {
					t.Fatal(err)
				}
				request.PredecessorCheckpoint = status.Checkpoint
				request.GroupBudget.Resources = 3
				request.MaximumEdges = 3
				aligned, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
				if err != nil || len(aligned.Memberships) != 3 {
					t.Fatal("fresh-checkpoint page after ordinary Apply", err)
				}
				for _, entry := range aligned.Memberships {
					want := scimorganization.DirectoryMembershipDriftMissingSourceGrant
					if entry.GroupID == x.groupID {
						want = scimorganization.DirectoryMembershipDriftInSync
					}
					if entry.Drift.Kind != want || !entry.Drift.LocalGrant {
						t.Fatal("source attributions collapsed across distinct Groups")
					}
				}
			}
		})
	}
}

func TestNativeDirectoryGroupInventoryDriftPageBudgetsDoNotSkipUserAttribution(t *testing.T) {
	x := directoryGroupInventoryPageFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	other := directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, "GroupPageBudgetOther"), 201)
	config := directoryGroupInventoryPageConfig(t, x, []string{x.groupID, other})
	generation := x.start(t)
	reads := 0
	inspector := directoryGroupInventoryTracedInspector(t, x, config, directoryBatchDriftProjectionTrace{read: func(context.Context, pgx.TraceQueryStartData) { reads++ }})
	request := directoryGroupInventoryRequest(generation)
	request.GroupBudget.Resources, request.UserBudget.Resources, request.MaximumEdges = 2, 1, 2
	before := captureDirectoryDriftState(t, x, generation.ID)
	for _, edit := range []func(*ssopg.DirectoryGroupInventoryDriftRequest){
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.GroupBudget.Bytes = 1 },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.UserBudget.Bytes = 1 },
		func(r *ssopg.DirectoryGroupInventoryDriftRequest) { r.MaximumEdges = 1 },
	} {
		over := request
		edit(&over)
		if page, err := inspector.ObserveInventoryDriftPage(f.ctx, over); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("source/candidate overflow disclosed partial preview or successor", err)
		}
	}
	if reads != 0 || captureDirectoryDriftState(t, x, generation.ID) != before {
		t.Fatal("overflow read attribution or changed native effects", reads)
	}
	if _, err := x.native.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: x.bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"UnknownUserBeyondGroupLookup"}`)}); err != nil {
		t.Fatal(err)
	}
	if page, err := inspector.ObserveInventoryDriftPage(f.ctx, request); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) || reads != 0 {
		t.Fatal("larger User inventory skipped lookup or issued a Group successor", reads, err)
	}
	request.UserBudget.Resources = 2
	if page, err := inspector.ObserveInventoryDriftPage(f.ctx, request); err != nil || len(page.Memberships) != 2 || reads != 4 {
		t.Fatal("bounded complete User lookup did not restore exact positive attribution", reads, err)
	}
}

func TestNativeDirectoryGroupInventoryDriftPageOmitsNestedAndDeletedWithoutRemoval(t *testing.T) {
	x := directoryGroupInventoryPageFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	child := directoryGroupInventoryPageCreate(t, x, "GroupPageRetainedChild")
	childID := directoryFixtureSCIMID(t, child, 201)
	if _, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupPatch, Credential: x.bearer, ResourceID: x.groupID, IfMatch: x.groupETag, IdempotencyKey: "group-page-nested-child", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"type":"Group","value":"` + childID + `"}]}]}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupDelete, Credential: x.bearer, ResourceID: childID, IfMatch: child.ETag}); err != nil {
		t.Fatal(err)
	}
	generation := x.start(t)
	inspector := directoryGroupInventoryInspector(t, x, f.pool, directoryGroupInventoryPageConfig(t, x, []string{x.groupID, childID}))
	request := directoryGroupInventoryRequest(generation)
	request.GroupBudget.Resources = 1
	request.UserBudget.Resources = 1
	before := captureDirectoryDriftState(t, x, generation.ID)
	page, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	var entries []ssopg.DirectoryGroupInventoryDriftEntry
	for reads := 0; ; reads++ {
		if reads > 2 {
			t.Fatal("native two-Group keyset did not terminate")
		}
		entries = append(entries, page.Memberships...)
		if page.Complete {
			break
		}
		page, err = inspector.ContinueInventoryDriftPage(f.ctx, page.Next, directoryGroupInventoryPageBudget(request))
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(entries) != 1 || entries[0].GroupID != x.groupID || entries[0].MemberResourceID != x.userID || entries[0].Drift.Kind != scimorganization.DirectoryMembershipDriftMissingSourceGrant || captureDirectoryDriftState(t, x, generation.ID) != before {
		t.Fatal("nested or deleted Group became flattened attribution, reverse removal or a preview effect")
	}
}

func TestNativeDirectoryGroupInventoryDriftPageRetainsOriginalPermissionAndGeneration(t *testing.T) {
	for _, mode := range []string{"inspection withdrawn", "actor epoch", "generation canceled", "provider disabled", "mapping changed", "foreign owner", "original deadline"} {
		t.Run(mode, func(t *testing.T) {
			x := directoryGroupInventoryPageFixture(t)
			f := x.provider.f
			directoryGroupInventoryActiveUser(t, x)
			other := directoryFixtureSCIMID(t, directoryGroupInventoryPageCreate(t, x, "GroupPageContinuationOther"), 201)
			generation := x.start(t)
			config := directoryGroupInventoryPageConfig(t, x, []string{x.groupID, other})
			policy := directoryGroupInventoryPolicy(x)
			denied, calls := false, 0
			var originalDeadline time.Time
			config.ApplyAuthorization = directoryGroupPolicy(func(ctx context.Context, d authorization.DecisionContext, epoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				evidence, err := policy(ctx, d, epoch)
				calls++
				if denied {
					evidence.Decision.Outcome = authorization.Deny
				}
				if mode == "original deadline" {
					if calls == 1 {
						originalDeadline = time.Now().Add(500 * time.Millisecond)
						evidence.ValidUntil = originalDeadline
					} else {
						evidence.ValidUntil = time.Now().Add(time.Hour)
					}
				}
				return evidence, err
			})
			inspector := directoryGroupInventoryInspector(t, x, f.pool, config)
			request := directoryGroupInventoryRequest(generation)
			request.GroupBudget.Resources = 1
			request.UserBudget.Resources = 1
			page, err := inspector.ObserveInventoryDriftPage(f.ctx, request)
			if err != nil || page.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
				t.Fatal("original Group preview cursor", err)
			}
			selected := inspector
			switch mode {
			case "inspection withdrawn":
				denied = true
			case "actor epoch":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1 AND policy_namespace=$2 AND subject_id=$3`, string(x.scope.TenantID), directoryTestAuthority, directoryTestActor); err != nil {
					t.Fatal(err)
				}
			case "generation canceled":
				if _, err := x.sync.Cancel(f.ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID, ExpectedVersion: generation.Version, Key: directoryGenerationKey(t, "group-page-cancel")}); err != nil {
					t.Fatal(err)
				}
			case "provider disabled":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
					t.Fatal(err)
				}
			case "mapping changed":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET metadata_mapping_version=COALESCE(metadata_mapping_version,mapping_version)+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.scope.ProviderID); err != nil {
					t.Fatal(err)
				}
			case "foreign owner":
				selected = directoryGroupInventoryInspector(t, x, f.pool, config)
			case "original deadline":
				select {
				case <-time.After(time.Until(originalDeadline) + 10*time.Millisecond):
				case <-f.ctx.Done():
					t.Fatal("deadline fixture timed out")
				}
			}
			before := captureDirectoryDriftState(t, x, generation.ID)
			if result, err := selected.ContinueInventoryDriftPage(f.ctx, page.Next, directoryGroupInventoryPageBudget(request)); err == nil || !reflect.DeepEqual(result, ssopg.DirectoryGroupInventoryDriftPage{}) {
				t.Fatal("changed or renewed original authority disclosed Group successor", err)
			}
			if captureDirectoryDriftState(t, x, generation.ID) != before {
				t.Fatal("denied continuation changed native state")
			}
		})
	}
}

func TestNativeDirectoryGroupInventoryDriftPageRejectsChangingAttributionAndOtherPageEpoch(t *testing.T) {
	for _, mode := range []string{"local member epoch", "other Group changed"} {
		t.Run(mode, func(t *testing.T) {
			x := directoryGroupInventoryPageFixture(t)
			f := x.provider.f
			directoryGroupInventoryActiveUser(t, x)
			otherResponse := directoryGroupInventoryPageCreate(t, x, "GroupPageUnselectedEpoch")
			other := directoryFixtureSCIMID(t, otherResponse, 201)
			ids := []string{x.groupID, other}
			slices.Sort(ids)
			unselected := ids[1]
			group, err := x.groups.Execute(f.ctx, scim.Request{Operation: scim.GroupGet, Credential: x.bearer, ResourceID: unselected})
			if err != nil {
				t.Fatal(err)
			}
			generation := x.start(t)
			config := directoryGroupInventoryPageConfig(t, x, ids)
			reads, changed := 0, false
			var changeErr error
			trace := directoryBatchDriftProjectionTrace{read: func(ctx context.Context, _ pgx.TraceQueryStartData) {
				reads++
				if changed || mode == "local member epoch" && reads != 2 || mode != "local member epoch" && reads != 1 {
					return
				}
				if mode == "local member epoch" {
					_, changeErr = f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(x.scope.TenantID), string(x.scope.OrganizationID), x.userID)
				} else {
					_, changeErr = x.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: x.bearer, ResourceID: unselected, IfMatch: group.ETag, IdempotencyKey: "group-page-other-epoch", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Changed outside selected page","members":[{"type":"User","value":"` + x.userID + `"}]}`)})
				}
				changed = changeErr == nil
			}}
			inspector := directoryGroupInventoryTracedInspector(t, x, config, trace)
			request := directoryGroupInventoryRequest(generation)
			request.GroupBudget.Resources = 1
			request.UserBudget.Resources = 1
			if page, err := inspector.ObserveInventoryDriftPage(f.ctx, request); err == nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) || !changed || changeErr != nil {
				t.Fatal("changed local/source observation disclosed Group page or successor", reads, changed, changeErr, err)
			}
		})
	}
}

func TestNativeDirectoryGroupInventoryDriftPageRequiresInventoryPurpose(t *testing.T) {
	x := directoryGroupInventoryPageFixture(t)
	f := x.provider.f
	directoryGroupInventoryActiveUser(t, x)
	generation := x.start(t)
	request := directoryGroupInventoryRequest(generation)
	ordinary, err := x.sync.WithGroupEdges(x.workerConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []*ssopg.DirectoryGroupSyncService{ordinary, directoryDriftInspector(t, x)} {
		if page, err := service.ObserveInventoryDriftPage(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("Apply or target-known inspection authorized paged enumeration", err)
		}
	}
}
