//go:build integration

package postgres

import scim "github.com/faustbrian/go-scim"

// Reuse production key ordering and Go binding types, without adding an API.
func DirectorySourcePassPlanKeyForTest(scope scim.Scope, generation DirectorySyncGeneration) []any {
	return (directorySourcePassGeneration{scope: scope, generation: generation}).arguments()
}
