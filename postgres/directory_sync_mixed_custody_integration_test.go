//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestNativeRetainedDirectoryMixedSyncServiceConfiguration(t *testing.T) {
	j := newDirectoryMixedJourney(t)
	f := j.fixture.provider.f
	crypto := j.fixture.provider.config.Envelope
	keyReference := j.fixture.provider.config.KeyReference
	for _, test := range []struct {
		name         string
		crypto       *envelope.Service
		keyReference string
		valid        bool
	}{
		{name: "configured", crypto: crypto, keyReference: keyReference, valid: true},
		{name: "maximum-printable-key", crypto: crypto, keyReference: strings.Repeat("!", 128), valid: true},
		{name: "missing-envelope", keyReference: keyReference},
		{name: "missing-key", crypto: crypto},
		{name: "space-in-key", crypto: crypto, keyReference: "retained key"},
		{name: "non-ascii-key", crypto: crypto, keyReference: "retained-\u00e4"},
		{name: "overlong-key", crypto: crypto, keyReference: strings.Repeat("k", 129)},
	} {
		t.Run(test.name, func(t *testing.T) {
			worker, err := ssopg.NewRetainedDirectoryMixedSyncService(f.pool, j.scope, j.config, test.crypto, test.keyReference)
			if test.valid {
				if err != nil || worker == nil {
					t.Fatal("configured standalone retained executor was rejected", err)
				}
			} else if !errors.Is(err, sso.ErrInvalidInput) || worker != nil {
				t.Fatal("invalid custody configuration did not fail closed", err)
			}
		})
	}
	invalidConfig := j.config
	invalidConfig.ApplyAuthorization = nil
	if worker, err := ssopg.NewRetainedDirectoryMixedSyncService(f.pool, j.scope, invalidConfig, crypto, keyReference); !errors.Is(err, sso.ErrInvalidInput) || worker != nil {
		t.Fatal("retained executor bypassed mixed service configuration", err)
	}
}

func TestNativeDirectorySyncMixedResumesRetainedOriginal(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "original-suffix"
		if cancel {
			name = "canceled-prefix"
		}
		t.Run(name, func(t *testing.T) {
			j := newDirectoryMixedJourney(t)
			installRetainedMixedCustody(t, j)
			x, f := j.fixture, j.fixture.provider.f
			request := j.request
			request.Deltas = request.Deltas[:2]
			loss, fault := providerLossService(t, f, x.provider.config, "INSERT INTO organization.directory_membership_grants")
			loss, err := loss.ForOrganization(string(x.scope.OrganizationID))
			if err != nil {
				t.Fatal(err)
			}
			admin, err := loss.DirectorySync(x.scope.ConnectionID, directoryAdminPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			worker, err := admin.WithRetainedMixedChildren(j.config)
			if err != nil {
				t.Fatal(err)
			}
			partial, err := worker.ApplyGeneration(f.ctx, request)
			if !fault.seen.Load() || !fault.lost.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || partial.Checkpoint != ([32]byte{}) {
				t.Fatal("did not stop after the first original child committed", err)
			}
			assertRetainedMixedOriginalEffects(t, j, 1)
			var original []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&original); err != nil || len(original) == 0 || bytes.Contains(original, []byte(j.users[0])) {
				t.Fatal("pending original was not retained confidentially", err)
			}
			fresh, err := ssopg.NewRetainedDirectoryMixedSyncService(f.pool, j.scope, j.config, x.provider.config.Envelope, x.provider.config.KeyReference)
			if err != nil {
				t.Fatal(err)
			}
			deniedConfig := j.config
			deniedConfig.ApplyAuthorization = directoryGroupPolicy(func(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
				return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
			})
			denied, err := ssopg.NewRetainedDirectoryMixedSyncService(f.pool, j.scope, deniedConfig, x.provider.config.Envelope, x.provider.config.KeyReference)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := denied.ResumeGeneration(f.ctx, j.generation.ID); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("resume bypassed current service-account authorization", err)
			}
			competing := request
			competing.Deltas = append([]sso.DirectoryDelta(nil), request.Deltas...)
			competing.Deltas[0], err = sso.NewDirectoryUserAdmissionDelta(commandID(t), j.users[0], string(j.revisions[0]))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.ApplyGeneration(f.ctx, competing); err == nil {
				t.Fatal("competing input replaced original custody")
			}
			var retained []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&retained); err != nil || !bytes.Equal(original, retained) {
				t.Fatal("competing request changed retained original", err)
			}
			if cancel {
				held, err := x.sync.Status(f.ctx, j.generation.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.sync.CancelExact(f.ctx, j.generation.ID, held.Version); err != nil {
					t.Fatal(err)
				}
			}
			result, err := fresh.ResumeGeneration(f.ctx, j.generation.ID)
			if cancel {
				if !errors.Is(err, sso.ErrDirectoryReconciliation) || len(result.ChildOutcomes) != 1 || result.Checkpoint != ([32]byte{}) {
					t.Fatal("cancel did not reconcile only the committed original", err)
				}
			} else if err != nil || len(result.ChildOutcomes) != 2 || result.Checkpoint == ([32]byte{}) {
				t.Fatal("fresh native owner did not resume the retained original suffix", err)
			}
			if len(result.ChildOutcomes) == 0 || result.ChildOutcomes[0].Binding.CommandID != j.childIDs[0] || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("resume lost original child receipt")
			}
			var wiped bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(j.generation.ID)).Scan(&wiped); err != nil || !wiped {
				t.Fatal("settlement retained confidential batch bytes", err)
			}
			status, err := x.sync.Status(f.ctx, j.generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			if cancel {
				assertRetainedMixedOriginalEffects(t, j, 1)
				if status.State != ssopg.DirectorySyncCanceled || status.Checkpoint != j.generation.Checkpoint || status.ReadCount != 0 || status.AppliedCount != 0 {
					t.Fatal("canceled prefix advanced the original checkpoint")
				}
			} else {
				assertRetainedMixedOriginalEffects(t, j, 2)
				if status.Version != j.generation.Version+2 || status.ReadCount != 2 || status.AppliedCount != 2 || status.Checkpoint != result.Checkpoint {
					t.Fatal("retained resume did not settle the same bounded batch exactly once")
				}
			}
			if _, err := fresh.ResumeGeneration(f.ctx, j.generation.ID); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("closed custody unexpectedly resumed", err)
			}
			if after, err := x.sync.Status(f.ctx, j.generation.ID); err != nil || after != status {
				t.Fatal("closed resume advanced checkpoint twice", err)
			}
			if !cancel {
				replay, err := j.worker(t, f.pool).ApplyGeneration(f.ctx, request)
				if err != nil || !reflect.DeepEqual(replay, result) {
					t.Fatal("explicit original replay behavior changed", err)
				}
			}
		})
	}
}

func assertRetainedMixedOriginalEffects(t *testing.T, j directoryMixedJourney, want int) {
	t.Helper()
	f := j.fixture.provider.f
	var grants, commands int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.directory_membership_grants WHERE resource_id IN ($1,$2) AND active),
 (SELECT count(*) FROM identity.commands WHERE purpose=$3 AND state='committed')`, j.users[0], j.users[1],
		sso.DirectoryUserAdmissionOperation().OperationID).Scan(&grants, &commands)
	if err != nil || grants != want || commands != want {
		t.Fatal("original child effect/receipt count changed", grants, commands, want, err)
	}
}

func installRetainedMixedCustody(t *testing.T, j directoryMixedJourney) {
	t.Helper()
	f := j.fixture.provider.f
	next, err := (ssopg.DirectorySyncMixedCustodyMigrationSource{Version: 700}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := append(append(migrationList(nil), j.fixture.generationHistory...), next...)
	cfg, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = f.database
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("expand custody after the exact installed generation history", err)
	}
}
