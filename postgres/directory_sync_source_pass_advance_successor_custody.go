package postgres

import (
	"bytes"
	"context"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

type directorySourcePassCursorRecovery interface {
	RecoverSealedDirectorySourcePassCursor(context.Context, scimpostgres.DirectorySourcePassCursorKind, []byte, []organizationpg.DirectorySourceCommittedChild) ([]byte, error)
}

// Rewrap only the retained selection after the original child owner has
// authenticated every committed authority-changing child. Native recovery owns
// scope, purpose, epoch and Organization successor authentication; it cannot be
// replaced by selecting a new inventory page or observing a new source epoch.
func rewrapDirectorySourcePassSuccessor(ctx context.Context, source directorySourcePassCursorRecovery,
	before, selected directorySourcePassFrontier, children []organizationpg.DirectorySourceCommittedChild) (directorySourcePassFrontier, error) {
	var zero directorySourcePassFrontier
	if ctx == nil || source == nil {
		return zero, sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if len(children) > 1000 || !validDirectorySourcePassAdvance(&before, selected, time.Now().UTC()) {
		return zero, sso.ErrDirectoryReconciliation
	}

	next := selected
	next.cursor = bytes.Clone(selected.cursor)
	next.terminal = bytes.Clone(selected.terminal)
	complete := false
	defer func() {
		if !complete {
			clear(next.cursor)
			clear(next.terminal)
		}
	}()
	if len(children) == 0 {
		complete = true
		return next, nil
	}

	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	kind, retained, err := directorySourcePassSuccessorPurpose(selected)
	if err != nil {
		return zero, err
	}
	wire, err := recoverDirectorySourcePassSuccessorCursor(ctx, source, kind, retained, children)
	if err != nil {
		return zero, err
	}
	if kind == scimpostgres.DirectorySourcePassUserTerminal {
		clear(next.terminal)
		next.terminal = wire
	} else {
		clear(next.cursor)
		next.cursor = wire
	}
	if selected.phase.nativeLane() == directorySourcePassGroups {
		// Group continuations carry the original User terminal independently.
		// Rewrap both purposes through the same authenticated owner chain.
		terminal, err := recoverDirectorySourcePassSuccessorCursor(ctx, source, scimpostgres.DirectorySourcePassUserTerminal, before.terminal, children)
		if err != nil {
			return zero, err
		}
		clear(next.terminal)
		next.terminal = terminal
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !validDirectorySourcePassEffectfulAdvance(before, next, time.Now().UTC()) {
		return zero, sso.ErrDirectoryReconciliation
	}
	complete = true
	return next, nil
}

// This selects successor custody only, not the predecessor's first-page or
// zero-effect authorization purpose. An unstarted Users frontier has no native
// cursor and cannot be promoted into one by this helper.
func directorySourcePassSuccessorPurpose(next directorySourcePassFrontier) (scimpostgres.DirectorySourcePassCursorKind, []byte, error) {
	if !validDirectorySourcePassFrontier(next, time.Now().UTC()) {
		return 0, nil, sso.ErrDirectoryReconciliation
	}
	switch next.phase.nativeLane() {
	case directorySourcePassUsers:
		if len(next.cursor) != 0 {
			return scimpostgres.DirectorySourcePassUserCursor, next.cursor, nil
		}
	case directorySourcePassGroups:
		return scimpostgres.DirectorySourcePassGroupCursor, next.cursor, nil
	case directorySourcePassGroupsStart, directorySourcePassInventoryExhausted, directorySourcePassRetainedGroupsStart, directorySourcePassRetainedGroups:
		return scimpostgres.DirectorySourcePassUserTerminal, next.terminal, nil
	}
	return 0, nil, sso.ErrDirectoryReconciliation
}

func recoverDirectorySourcePassSuccessorCursor(ctx context.Context, source directorySourcePassCursorRecovery,
	kind scimpostgres.DirectorySourcePassCursorKind, retained []byte, children []organizationpg.DirectorySourceCommittedChild) ([]byte, error) {
	wire, err := source.RecoverSealedDirectorySourcePassCursor(ctx, kind, retained, children)
	if err != nil {
		clear(wire)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		clear(wire)
		return nil, err
	}
	if len(wire) == 0 || len(wire) > 8192 {
		clear(wire)
		return nil, sso.ErrDirectoryReconciliation
	}
	return wire, nil
}
