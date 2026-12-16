//go:build integration

package postgres_test

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeDirectorySourcePassFrontierCASAndCrashRead(t *testing.T) {
	j := newDirectoryMixedJourney(t)
	installRetainedMixedCustody(t, j)
	f := j.fixture.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassFrontierSQLForTest); err != nil {
		t.Fatal("expand nullable frontier", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	g := j.generation
	scope := j.scope
	deadline := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	args := []any{string(g.ID), string(scope.TenantID), string(scope.OrganizationID), string(g.Provider), scope.ConnectionID,
		strconv.FormatUint(g.Number, 10), strconv.FormatUint(g.MappingVersion, 10), strconv.FormatUint(g.ProviderVersion, 10),
		g.Checkpoint[:], strconv.FormatUint(g.Version, 10), "3", "7", deadline, "users", []byte(nil), nil, []byte(nil), []byte(nil), []byte(nil)}
	advance := func(bindings []any, want int64) {
		t.Helper()
		tag, err := f.pool.Raw().Exec(f.ctx, ssopg.DirectorySourcePassAdvanceSQLForTest, bindings...)
		if err != nil || tag.RowsAffected() != want {
			t.Fatal("frontier CAS result", tag.RowsAffected(), want, err)
		}
	}
	advance(args, 1)
	advance(args, 0) // Same exact predecessor after an ambiguous return cannot advance twice.
	args[9], args[15] = strconv.FormatUint(g.Version+1, 10), "users"
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state='reconciling',pending_batch=$2,pending_original=$3 WHERE generation_id=$1`,
		string(g.ID), bytes.Repeat([]byte{0x63}, 32), []byte{0x64}); err != nil {
		t.Fatal("prepare unresolved storage original", err)
	}
	blocked := append([]any(nil), args...)
	blocked[14] = []byte{1, 2, 3}
	advance(blocked, 0)
	var retained []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_original FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(g.ID)).Scan(&retained); err != nil || !bytes.Equal(retained, []byte{0x64}) {
		t.Fatal("frontier replaced pending original authority", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations
 SET state='running',pending_batch=NULL WHERE generation_id=$1`, string(g.ID)); err != nil {
		t.Fatal("settle storage fixture original", err)
	}
	renewed := append([]any(nil), args...)
	renewed[12], renewed[14] = deadline.Add(time.Second), []byte{1, 2, 3}
	advance(renewed, 0)
	for _, axis := range []int{0, 1, 2, 3, 4, 5, 6, 7, 9} {
		foreign := append([]any(nil), args...)
		if axis >= 5 {
			foreign[axis] = "999"
		} else {
			foreign[axis] = "foreign"
		}
		advance(foreign, 0)
	}
	wrongCheckpoint := append([]any(nil), args...)
	wrongCheckpoint[8] = bytes.Repeat([]byte{0x47}, 32)
	advance(wrongCheckpoint, 0)
	args[14] = []byte{1, 2, 3} // SQL is the storage boundary; native authenticity is tested by its owner.
	advance(args, 1)
	read := append([]any(nil), args[:10]...)
	read[9] = strconv.FormatUint(g.Version+2, 10)
	var version, epoch, phase string
	var originalDeadline time.Time
	var cursor, terminal []byte
	if err := f.pool.Raw().QueryRow(f.ctx, ssopg.DirectorySourcePassReadSQLForTest, read...).Scan(&version, &epoch, &originalDeadline, &phase, &cursor, &terminal); err != nil ||
		version != "3" || epoch != "7" || phase != "users" || !deadline.Equal(originalDeadline) || !bytes.Equal(cursor, []byte{1, 2, 3}) {
		t.Fatal("fresh read did not retain original traversal", err)
	}
	var state string
	var checkpoint []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,checkpoint FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(g.ID)).Scan(&state, &checkpoint); err != nil ||
		state != "running" || !bytes.Equal(checkpoint, g.Checkpoint[:]) {
		t.Fatal("structural custody asserted completion", err)
	}
}

func TestNativeDirectorySourcePassFrontierRejectsMalformedWrites(t *testing.T) {
	j := newDirectoryMixedJourney(t)
	installRetainedMixedCustody(t, j)
	f := j.fixture.provider.f
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, ssopg.DirectorySourcePassFrontierSQLForTest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for name, suffix := range map[string]string{
		"ungrouped":     "source_pass_epoch=1",
		"skipped Users": "source_pass_connection_version=1,source_pass_epoch=1,source_pass_valid_until=clock_timestamp()+interval '1 minute',source_pass_phase='groups'",
		"expired":       "source_pass_connection_version=1,source_pass_epoch=1,source_pass_valid_until=clock_timestamp()-interval '1 second',source_pass_phase='users'",
		"oversized":     "source_pass_connection_version=1,source_pass_epoch=1,source_pass_valid_until=clock_timestamp()+interval '1 minute',source_pass_phase='users',source_pass_cursor=decode(repeat('ab',8193),'hex')",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET version=version+1,`+suffix+` WHERE generation_id=$1`, string(j.generation.ID))
			if err == nil {
				t.Fatal("malformed frontier persisted")
			}
		})
	}
}
