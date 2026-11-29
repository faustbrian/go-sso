package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// WithProviderDeletionSCIMRetirement selects the native exact-connection
// retirement adapter on this provider service's primary. Install the SCIM
// base and managed connection histories first. The selection performs no
// I/O or consumer acknowledgement and does not select credential issuance:
// the SCIM Writes configuration, if supplied, is not retained.
func (s *ProviderService) WithProviderDeletionSCIMRetirement(c scimpg.ManagedConnectionServiceConfig) (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil {
		return nil, sso.ErrInvalidInput
	}
	c.Writes = nil
	store, err := scimpg.NewManagedConnectionService(s.pool, c)
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.deletionSCIM = store
	return &selected, nil
}

// RetireProviderSCIMConnection revokes one exact managed connection version
// during an admitted enterprise provider deletion. It preserves held
// history, credentials in digest form, unrelated directory data, and all
// consumer states. Repeat the same arguments as the same authorized operator
// after uncertainty. Failed selects a proved noncommit for the same target.
// Only the native command journal can recover the original result, never a
// later observation of the connection row.
func (s *ProviderService) RetireProviderSCIMConnection(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, connection scim.ConnectionID, expectedVersion uint64, failed identity.CommandID,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, expectedVersion, failed)
	if err != nil {
		return zero, err
	}
	if _, err := scim.ParseConnectionID(string(connection)); err != nil || expectedVersion == 0 {
		return zero, sso.ErrInvalidInput
	}
	if s.deletionSCIM == nil {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	target := scimpg.SSOProviderDeletionConnectionRetirementScope{
		Scope: scim.ConnectionScope{TenantID: s.authentication.TenantID, OrganizationID: organization.ID(s.updateOrganization),
			ProviderID: scim.ProviderID(provider), ProviderConnectionID: connection},
		CascadeID: parsed, CascadeGeneration: generation, ExpectedVersion: expectedVersion,
	}
	fields, err := target.Fields()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	phase := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: parsed, Generation: generation}}
	version, err := readProviderDeletionSCIMSource(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMSourceSQL, phase.scimRetirementArgs()...))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	fields = append(fields, identity.FeatureField{Name: "provider.scim-retirement-source-version",
		Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}})
	phase.scimRetirement = &providerDeletionSCIMRetirementWork{target: target, fields: fields, sourceVersion: version}
	result, err := phase.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type providerDeletionSCIMRetirementWork struct {
	target        scimpg.SSOProviderDeletionConnectionRetirementScope
	fields        []identity.FeatureField
	sourceVersion uint64
	applied       bool
}

func (p *providerDeletionSCIMRetirementWork) appendSelector(selector []byte) []byte {
	selector = append(selector, 0)
	selector = append(selector, string(p.target.Scope.ProviderConnectionID)...)
	selector = append(selector, 0)
	return strconv.AppendUint(selector, p.target.ExpectedVersion, 10)
}

func (p *providerDeletionSessionAckPhase) scimRetirementArgs() []any {
	contract := p.service.deletion.ConsumerContracts["scim"]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
}

const selectProviderDeletionSCIMSourceSQL = `SELECT c.aggregate_version::text` + providerDeletionSCIMSourceScopeSQL

const providerDeletionSCIMSourceScopeSQL = providerDeletionOriginalSourceSQL + `
 AND u.consumer_id='scim' AND u.state IN ('pending','applied')
 AND u.contract_version=$7 AND u.contract_fingerprint=$8`

const lockProviderDeletionSCIMSourceSQL = selectProviderDeletionSCIMSourceSQL + ` AND u.state='pending' FOR SHARE OF p,c,e,u`

func readProviderDeletionSCIMSource(row interface{ Scan(...any) error }) (uint64, error) {
	var raw string
	if err := row.Scan(&raw); err != nil {
		return 0, err
	}
	version, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || version < 2 || strconv.FormatUint(version, 10) != raw {
		return 0, identity.UnavailableError{}
	}
	return version, nil
}

func (p *providerDeletionSessionAckPhase) requireSCIMRetirementSource(ctx context.Context, w kernel.Work) error {
	return p.requirePendingSCIMSource(ctx, w, p.scimRetirement.sourceVersion)
}

func (p *providerDeletionSessionAckPhase) requirePendingSCIMSource(ctx context.Context, w kernel.Work, expected uint64) error {
	rows, err := w.Query(ctx, lockProviderDeletionSCIMSourceSQL, p.scimRetirementArgs()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	version, err := readProviderDeletionSCIMSource(rows)
	if err != nil {
		return err
	}
	if version != expected {
		return identity.ForbiddenError{}
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applySCIMRetirement(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	target := p.scimRetirement.target
	result, err := p.service.deletionSCIM.RetireSSOProviderConnection(ctx, w, p, c, target, p.admission.organization)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	transition := target.Transition()
	if result.Version != transition.AfterVersion {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	p.scimRetirement.applied = true
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}
