//go:build integration

package postgres

// Test-only access allows the existing real native fixtures to exercise the
// exact storage statements without exposing a production worker API.
const DirectorySourcePassFrontierSQLForTest = directorySourcePassFrontierSQL
const DirectorySourcePassAdvanceSQLForTest = directorySourcePassAdvanceSQL
const DirectorySourcePassReadSQLForTest = directorySourcePassReadSQL
