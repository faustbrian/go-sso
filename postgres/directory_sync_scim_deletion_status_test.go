package postgres

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

func TestReadDirectorySCIMDeletionWorkFailsClosed(t *testing.T) {
	const command = "AAAAAAAAAAAAAAAAAAAAAQ"
	failure := errors.New("unavailable directory rows")
	for _, tc := range []struct {
		name string
		rows directoryDeletionWorkRows
		want DirectorySyncSCIMDeletionDirectoryWork
		err  error
	}{
		{name: "absent"},
		{name: "running", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "running", false}}},
			want: DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: command, State: DirectorySyncRunning}},
		{name: "running-held", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "running", true}}},
			want: DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: command, State: DirectorySyncRunning, BatchHeld: true}},
		{name: "reconciling", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "reconciling", true}}},
			want: DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: command, State: DirectorySyncReconciling, BatchHeld: true}},
		{name: "canceling", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "canceling", true}}},
			want: DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: command, State: DirectorySyncCanceling, BatchHeld: true}},
		{name: "duplicate", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "running", false}, {command, "running", false}}}, err: sso.ErrUnavailable},
		{name: "malformed-id", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{"not-a-command", "running", false}}}, err: sso.ErrUnavailable},
		{name: "unknown-state", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "unknown", true}}}, err: sso.ErrUnavailable},
		{name: "settled-state", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "canceled", false}}}, err: sso.ErrUnavailable},
		{name: "missing-reconciliation-hold", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "reconciling", false}}}, err: sso.ErrUnavailable},
		{name: "missing-cancellation-hold", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "canceling", false}}}, err: sso.ErrUnavailable},
		{name: "unavailable-absence", rows: directoryDeletionWorkRows{rowErr: failure}, err: failure},
		{name: "scan-error", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "running", false}}, scanErr: failure}, err: failure},
		{name: "late-storage-error", rows: directoryDeletionWorkRows{records: []directoryDeletionWorkRow{{command, "running", false}}, rowErr: failure}, err: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readDirectorySCIMDeletionWork(&tc.rows)
			if got != tc.want || !errors.Is(err, tc.err) || !tc.rows.closed {
				t.Fatal("directory-work read returned partial, inconsistent or unavailable evidence, or retained its rows", err)
			}
		})
	}
}

func TestDirectorySCIMDeletionDirectoryWorkFormattingIsRedacted(t *testing.T) {
	result := DirectorySyncSCIMDeletionDirectoryWork{Present: true, GenerationID: identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ"), State: DirectorySyncReconciling, BatchHeld: true}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		printed := fmt.Sprintf(format, result)
		if strings.Contains(printed, string(result.GenerationID)) || strings.Contains(printed, string(result.State)) || !strings.Contains(printed, "redacted") {
			t.Fatal("status formatting disclosed native work")
		}
	}
}

type directoryDeletionWorkRow struct {
	id, state string
	held      bool
}

type directoryDeletionWorkRows struct {
	pgx.Rows
	records         []directoryDeletionWorkRow
	index           int
	scanErr, rowErr error
	closed          bool
}

func (r *directoryDeletionWorkRows) Next() bool {
	r.index++
	return r.index <= len(r.records)
}

func (r *directoryDeletionWorkRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	row := r.records[r.index-1]
	*dest[0].(*string), *dest[1].(*string), *dest[2].(*bool) = row.id, row.state, row.held
	return nil
}

func (r *directoryDeletionWorkRows) Err() error { return r.rowErr }
func (r *directoryDeletionWorkRows) Close()     { r.closed = true }
