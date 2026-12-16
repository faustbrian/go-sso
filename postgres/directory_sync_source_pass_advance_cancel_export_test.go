//go:build integration

package postgres

import (
	"testing"
	"time"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

const DirectorySourcePassCanceledMigrationSQLForTest = directorySourcePassFrontierSQL + directorySourcePassSelectedHoldSQL

func DirectorySourcePassCanceledStatementForTest(t *testing.T, held DirectorySyncGeneration, batch sso.DirectoryDeltaBatch,
	bindings scimpostgres.DirectorySourceBindings, epoch uint64, marker, ciphertext []byte, completed *sso.DirectoryApplyResult) (string, []any) {
	t.Helper()
	original := directorySourcePassAdvanceHeldOriginal{key: directorySourcePassGeneration{scope: bindings.Scope, generation: held}, batch: batch,
		commitment: [32]byte(marker), ciphertext: ciphertext,
		before: directorySourcePassFrontier{connectionVersion: bindings.ConnectionVersion, epoch: epoch, validUntil: bindings.ValidUntil,
			phase: directorySourcePassGroupsStart, terminal: []byte("trigger-only predecessor terminal")}}
	_, args, err := directorySourcePassAdvanceCanceledProjection(original, completed, time.Now().UTC())
	if err != nil {
		t.Fatal("derive exact original canceled projection", err)
	}
	return directorySourcePassAdvanceCanceledSQL, append(args, bindings.ValidUntil)
}
