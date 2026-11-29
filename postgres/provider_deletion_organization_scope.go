package postgres

import (
	"strconv"

	identity "github.com/faustbrian/go-identity"
)

const selectProviderDeletionOrganizationSourceSQL = `SELECT c.aggregate_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text` + providerDeletionOrganizationScopeSQL

const providerDeletionOriginalSourceSQL = `
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1`

const providerDeletionOrganizationScopeSQL = providerDeletionOriginalSourceSQL + `
 AND u.consumer_id='organization' AND u.state IN ('pending','applied')
 AND u.contract_version=$7 AND u.contract_fingerprint=$8`

// Retirement preserves all held history. The provider row lock prevents an
// admission/hold change during mutation without making a legal hold itself a
// reason to leave live role links active.
const lockProviderDeletionOrganizationSourceSQL = selectProviderDeletionOrganizationSourceSQL +
	` AND u.state='pending' FOR SHARE OF p,c,e,u`

type providerDeletionOrganizationSource struct {
	generation     uint64
	mappingVersion uint64
}

func parseProviderDeletionOrganizationSource(generation, mapping string) (providerDeletionOrganizationSource, error) {
	var zero providerDeletionOrganizationSource
	version, versionErr := strconv.ParseUint(generation, 10, 64)
	mappingVersion, mappingErr := strconv.ParseUint(mapping, 10, 64)
	if versionErr != nil || mappingErr != nil || version < 2 || mappingVersion == 0 ||
		strconv.FormatUint(version, 10) != generation || strconv.FormatUint(mappingVersion, 10) != mapping {
		return zero, identity.UnavailableError{}
	}
	return providerDeletionOrganizationSource{generation: version, mappingVersion: mappingVersion}, nil
}

func readProviderDeletionOrganizationSource(row interface{ Scan(...any) error }) (providerDeletionOrganizationSource, error) {
	var generation, mapping string
	if err := row.Scan(&generation, &mapping); err != nil {
		return providerDeletionOrganizationSource{}, err
	}
	return parseProviderDeletionOrganizationSource(generation, mapping)
}
