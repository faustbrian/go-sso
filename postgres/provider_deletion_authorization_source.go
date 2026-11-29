package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func (p *providerDeletionSessionAckPhase) authorizationApplicationArgs() []any {
	selected := p.service.deletion.ConsumerContracts[providerDeletionAuthorizationConsumerID]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(selected.Version), selected.Fingerprint[:]}
}

// Native organization permission checks rebuild current roles on every call.
// Its exact applied proof therefore establishes native provider-role denial;
// no authorization subject epoch or independent cache projection is mutated.
func (p *providerDeletionSessionAckPhase) verifyAuthorizationOrganizationSource(stored storedProviderDeletionOrganizationConsumer) error {
	evidence := p.authorizationApplication
	command := identity.CommandID(base64.RawURLEncoding.EncodeToString(stored.command))
	if evidence.organizationCommand != "" && evidence.organizationCommand != command {
		return identity.UnavailableError{}
	}
	source := *p
	source.organizationApplication = &providerDeletionOrganizationApplicationEvidence{receipt: evidence.receipt, event: evidence.event}
	source.binding.CommandID = command
	_, err := source.verifyOrganizationApplication(stored)
	return err
}

// The organization row is immutable after application only while the retained
// guard is enabled. Its signed wire binds the exhausted batch, trigger and
// generation; neither an absent row nor a missing guard establishes denial.
const providerDeletionAuthorizationSourceRetentionSQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE t.tgrelid='sso_providers.provider_deletion_consumers'::regclass
 AND t.tgname='provider_deletion_consumers_session_application_guard'
 AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=31
 AND n.nspname='sso_providers' AND p.proname='keep_provider_deletion_session_consumer'
 AND p.prorettype='trigger'::regtype AND p.pronargs=0 AND NOT p.prosecdef
 AND p.proconfig=ARRAY['search_path=pg_catalog']::text[])
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid='sso_providers.provider_deletion_consumers'::regclass
 AND conname='provider_deletion_consumers_authorization_application_check' AND convalidated)`

type providerDeletionAuthorizationQuery interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

func (p *providerDeletionSessionAckPhase) checkAuthorizationOrganizationSource(ctx context.Context, w providerDeletionAuthorizationQuery) error {
	rows, err := w.Query(ctx, providerDeletionAuthorizationSourceRetentionSQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return identity.UnavailableError{}
	}
	var retained bool
	if err := rows.Scan(&retained); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil || !retained {
		return identity.UnavailableError{}
	}
	rows.Close()
	stored, err := readProviderDeletionOrganizationConsumerRows(w.Query(ctx, recoverProviderDeletionOrganizationConsumerApplicationSQL, p.organizationRetirementArgs()...))
	defer clear(stored.wire)
	if err != nil {
		return err
	}
	return p.verifyAuthorizationOrganizationSource(stored)
}

func (p *providerDeletionSessionAckPhase) lockAuthorizationOrganizationSource(ctx context.Context, w kernel.Work) error {
	return p.checkAuthorizationOrganizationSource(ctx, w)
}

func (p *providerDeletionSessionAckPhase) recoverAuthorizationOrganizationSource(ctx context.Context, w kernel.RecoveryWork) error {
	return p.checkAuthorizationOrganizationSource(ctx, w)
}
