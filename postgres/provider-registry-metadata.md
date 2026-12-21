# Protocol-neutral provider registry metadata

Select `ProviderService.WithProviderRegistryMetadata` when an authenticated
bearer administrator must inspect a mixed OIDC, OAuth2 and SAML registry without
selecting any protocol's registration or login machinery. This is a copy of the
existing native provider service, not another repository or authority owner.

Install the existing provider/update and protocol migrations first, including
the SAML protocol extension before storing SAML providers. Use the same normal
public dependencies and existing primary pool, native session, organization,
policy, audit and command configuration as `NewProviderService`. Selection does
no I/O and applies no DDL. It adds no tables, indexes, migration versions or
provider backfill. Leave existing expanded history installed on code rollback.

```go
// base is already configured. The caller owns its primary pool and native
// session/organization/policy dependencies. Imports: context, go-sso and
// go-sso/postgres (as postgres).
func registryMetadata(ctx context.Context, base *postgres.ProviderService,
    organizationID string, providerID sso.ProviderID,
) (sso.Provider, sso.ProviderListResult, error) {
    reader, err := base.WithProviderRegistryMetadata()
    if err != nil {
        return sso.Provider{}, sso.ProviderListResult{}, err
    }
    current, err := reader.ProviderGet(ctx, sso.ProviderGetRequest{
        OrganizationID: organizationID,
        ProviderID:     providerID,
    })
    if err != nil {
        return sso.Provider{}, sso.ProviderListResult{}, err
    }
    page, err := reader.ProviderList(ctx, sso.ProviderListRequest{
        OrganizationID: organizationID,
        Limit:          100,
    })
    if err != nil {
        return sso.Provider{}, sso.ProviderListResult{}, err
    }
    return current.Provider, page, nil
}
// current.Provider.Protocol is the stored protocol, not a login selection.
// Continue with page.NextCursor in the same organization. Each call checks
// current bearer, organization and org:sso-read authority independently.
```

Only existing safe provider IDs, organization, stored protocol, version,
enabled state and mapping/enforcement metadata are returned. Configuration and
credential envelopes are not opened or returned; metadata is not routing,
domain proof, credential authority or evidence that a provider can sign in.
Enforcement revision remains the separate `WithEnforcementPolicyMetadata`
selection. Pagination uses the existing organization-scoped stable ID cursor,
maximum 100 results and one-row lookahead; a cursor grants no authority.

The legacy static-only projection and browser metadata owner are unchanged.
The selected copy does not enable OAuth2/SAML registration, credential rotation,
enable/disable policy, login, JIT, synchronization or any HTTP route. Existing
mutation methods retain all their independent selection and authorization.
Missing and foreign providers preserve the existing redacted denial. Unknown
stored protocols and unavailable storage fail closed.

`TestNativeProviderRegistryMetadataMixedInventoryAndCurrentDenial` is the
direct-consumer fixture: actual native registration of all three protocols,
exact Get and keyset List, unreadable encrypted configuration, unchanged
ordinary OIDC reading, no credential/mutation state, foreign-scope denial and
withdrawn current read policy. It requires a disposable task-owned PostgreSQL;
it performs no provider calls and uses no real accounts or credentials.
