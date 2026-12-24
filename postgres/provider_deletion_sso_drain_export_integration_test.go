//go:build integration

package postgres

import (
	"context"
	"encoding/base64"

	database "github.com/faustbrian/go-postgres"
)

// SSODrainLimitationsForTest reports what still keeps the sso deletion
// consumer of the provider pending, as the acknowledgement checks it.
func SSODrainLimitationsForTest(ctx context.Context, pool *database.Pool, tenant, organization, provider, cascade string) ([]string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cascade)
	if err != nil {
		return nil, err
	}
	return ssoDrainLimitations(ctx, poolRows{pool.Raw()}, []any{tenant, organization, provider, raw, "1"})
}
