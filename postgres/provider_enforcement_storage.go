package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ensureProviderEnforcement joins the existing authorized registration Work;
// it owns no authority or transaction. An existing revision is never reset by
// registering another provider in the same organization.
func ensureProviderEnforcement(ctx context.Context, w kernel.Work, tenant identity.TenantID, organizationID string) error {
	_, err := w.Exec(ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES($1,$2,1,'disabled') ON CONFLICT (tenant_id,organization_id) DO NOTHING`, string(tenant), organizationID)
	return err
}
