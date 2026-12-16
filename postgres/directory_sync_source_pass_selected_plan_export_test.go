//go:build integration

package postgres

// Test-only access to the exact selected-page statements, not SQL copies.
const DirectorySelectedPagePrepareSQLForTest = directoryRetainSourcePassProposalSQL
const DirectorySelectedPageHoldSQLForTest = directoryHoldSelectedSourcePassPageSQL
const DirectorySelectedPageContinueSQLForTest = directoryContinueSelectedSourcePassPageSQL
