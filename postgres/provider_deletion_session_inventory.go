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
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSessionSource selects an original provider-owned issuance
// stream. Scan both selected streams for a provider with SP and IdP SAML.
type ProviderDeletionSessionSource uint8

const (
	// ProviderDeletionSessionSP covers provider callbacks for OIDC, OAuth2
	// and SP-initiated SAML.
	ProviderDeletionSessionSP ProviderDeletionSessionSource = iota + 1
	// ProviderDeletionSessionIDP covers IdP-initiated SAML confirmations.
	ProviderDeletionSessionIDP
)

// ProviderDeletionSessionCandidateQuery reads 1..64 source records. After is
// the exclusive position in the same provider, cascade, generation and
// source, or empty to start at the beginning. It is not a completion proof.
type ProviderDeletionSessionCandidateQuery struct {
	Source ProviderDeletionSessionSource
	After  identity.CommandID
	Limit  uint16
}

// ProviderDeletionSessionCandidateState describes issuance evidence, not
// current session authority or the deletion consumer's progress.
type ProviderDeletionSessionCandidateState uint8

const (
	// ProviderDeletionSessionIssued has an exact durable session receipt.
	ProviderDeletionSessionIssued ProviderDeletionSessionCandidateState = iota + 1
	// ProviderDeletionSessionUnresolved cannot establish issuance from the
	// retained receipt. Absence is not proof of noncommit or cleanup.
	ProviderDeletionSessionUnresolved
)

// ProviderDeletionSessionCandidate identifies one retained source record.
// IssuanceCommandID is present only when the session owner proved issuance.
type ProviderDeletionSessionCandidate struct {
	SourceCommandID   identity.CommandID
	IssuanceCommandID identity.CommandID
	State             ProviderDeletionSessionCandidateState
}

// ProviderDeletionSessionCandidatePage is one source page. An empty NextAfter
// means no further row was observed in this stream. Exhaustion does not
// acknowledge the consumer or settle an unresolved source.
type ProviderDeletionSessionCandidatePage struct {
	Candidates []ProviderDeletionSessionCandidate
	NextAfter  identity.CommandID
}

// ListProviderDeletionSessionCandidates returns a bounded page of original
// provider records and positively proven session issuance under current
// deletion authority. Install the selected concurrent inventory index before
// calling; an absent or invalid index fails closed. This does not contact the
// provider, mutate sessions, disclose credentials, or acknowledge deletion.
func (s *ProviderService) ListProviderDeletionSessionCandidates(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, query ProviderDeletionSessionCandidateQuery,
) (ProviderDeletionSessionCandidatePage, error) {
	var zero ProviderDeletionSessionCandidatePage
	if ctx == nil || s == nil || s.pool == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) ||
		generation == 0 || query.Limit == 0 || query.Limit > 64 {
		return zero, sso.ErrInvalidInput
	}
	index := query.Source.index()
	if index == "" {
		return zero, sso.ErrInvalidInput
	}
	var afterIDP []byte
	if query.After != "" {
		if _, err := identity.ParseCommandID(string(query.After)); err != nil {
			return zero, sso.ErrInvalidInput
		}
		if query.Source == ProviderDeletionSessionIDP {
			afterIDP, _ = base64.RawURLEncoding.Strict().DecodeString(string(query.After))
		}
	} else if query.Source == ProviderDeletionSessionIDP {
		afterIDP = []byte{} // zero-width sorts before every native 16-byte ID
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	rawCascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	protocol, err := s.providerDeletionInventoryScope(ctx, provider, rawCascade, generation, query.Source, index)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	// Fetch the next source row as lookahead. Applying the limit before
	// probing issuance keeps an all-unresolved page bounded and navigable.
	bindings := []any{string(s.authentication.TenantID), s.updateOrganization, string(provider), string(query.After), int32(query.Limit) + 1}
	statement := providerDeletionSessionSPPageSQL
	if query.Source == ProviderDeletionSessionIDP {
		statement, bindings[3] = providerDeletionSessionIDPPageSQL, afterIDP
	}
	rows, err := s.pool.Raw().Query(ctx, statement, bindings...)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	sources, err := readProviderDeletionInventorySources(rows, query.Source, protocol)
	rows.Close()
	if err != nil {
		return zero, providerError(ctx, err)
	}
	page, err := s.discoverProviderDeletionIssuances(ctx, sources, int(query.Limit))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	// Disclosure is subject to current authority as well as the scoped
	// original read; revocation during the page is not an authority lease.
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return page, nil
}

func (source ProviderDeletionSessionSource) index() string {
	switch source {
	case ProviderDeletionSessionSP:
		return "sso_providers.login_transactions_deletion_inventory_idx"
	case ProviderDeletionSessionIDP:
		return "sso_providers.saml_idp_confirmations_deletion_inventory_idx"
	default:
		return ""
	}
}

const providerDeletionSessionInventoryScopeSQL = `SELECT p.protocol,
 EXISTS(SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid=pg_catalog.to_regclass($9) AND indisvalid)
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='identity/session' AND u.state='pending' AND u.contract_version=$7 AND u.contract_fingerprint=$8`

func (s *ProviderService) providerDeletionInventoryScope(ctx context.Context, provider sso.ProviderID, cascade []byte, generation uint64,
	source ProviderDeletionSessionSource, index string,
) (string, error) {
	contract := s.deletion.ConsumerContracts["identity/session"]
	var protocol string
	var indexReady bool
	var indexName any
	if index != "" {
		indexName = index
	}
	err := s.pool.Raw().QueryRow(ctx, providerDeletionSessionInventoryScopeSQL,
		string(s.authentication.TenantID), s.updateOrganization, string(provider), cascade, strconv.FormatUint(generation, 10),
		providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:], indexName).Scan(&protocol, &indexReady)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", sso.ErrForbidden
	}
	if err != nil {
		return "", err
	}
	if source == ProviderDeletionSessionIDP && protocol != providerProtocolSAML {
		return "", sso.ErrInvalidInput
	}
	if (index != "" && !indexReady) || providerDeletionInventoryPurpose(source, protocol) == "" {
		return "", sso.ErrUnavailable
	}
	return protocol, nil
}

// Bound both ends of the composite range: the lower bound admits only the
// requested prefix or later prefixes, and the upper bound excludes every
// later prefix. Within that range the order is the native cursor order. Lead
// with provider_id to avoid the old tenant and global cursor indexes, which
// can otherwise scan unrelated rows before applying the limit.
const providerDeletionSessionSPPageSQL = `SELECT start_command_id,callback_command_id,protocol
 FROM sso_providers.login_transactions
 WHERE (provider_id,tenant_id,organization_id,start_command_id)>($3,$1,$2,$4)
 AND (provider_id,tenant_id,organization_id)<=($3,$1,$2)
 ORDER BY provider_id,tenant_id,organization_id,start_command_id LIMIT $5`

const providerDeletionSessionIDPPageSQL = `SELECT confirmation_id,completion_command_id,user_id
 FROM sso_providers.saml_idp_confirmations
 WHERE (provider_id,tenant_id,organization_id,confirmation_id)>($3,$1,$2,$4)
 AND (provider_id,tenant_id,organization_id)<=($3,$1,$2)
 ORDER BY provider_id,tenant_id,organization_id,confirmation_id LIMIT $5`

type providerDeletionInventorySource struct {
	source, candidate identity.CommandID
	purpose           string
	user              identity.UserID // only IdP confirmations own a source user
}

func providerDeletionInventoryPurpose(source ProviderDeletionSessionSource, protocol string) string {
	if source == ProviderDeletionSessionIDP {
		if protocol == providerProtocolSAML {
			return kernel.SSOSAMLIDPConfirmationOperation().OperationID
		}
		return ""
	}
	switch protocol {
	case providerProtocolOIDC:
		return "identity.sso.oidc-callback"
	case providerProtocolOAuth2:
		return kernel.SSOOAuth2SigninOperation().OperationID
	case providerProtocolSAML:
		return kernel.SSOSAMLSigninOperation().OperationID
	default:
		return ""
	}
}

func readProviderDeletionInventorySources(rows pgx.Rows, source ProviderDeletionSessionSource, protocol string) ([]providerDeletionInventorySource, error) {
	purpose := providerDeletionInventoryPurpose(source, protocol)
	sources := make([]providerDeletionInventorySource, 0)
	for rows.Next() {
		entry := providerDeletionInventorySource{purpose: purpose}
		if source == ProviderDeletionSessionSP {
			var start, callback, rowProtocol string
			if err := rows.Scan(&start, &callback, &rowProtocol); err != nil {
				return nil, err
			}
			if rowProtocol != protocol {
				return nil, sso.ErrUnavailable
			}
			entry.source, entry.candidate = identity.CommandID(start), identity.CommandID(callback)
			if entry.candidate == "" {
				return nil, sso.ErrUnavailable
			}
		} else {
			var arrival, confirmation []byte
			var user string
			if err := rows.Scan(&arrival, &confirmation, &user); err != nil {
				return nil, err
			}
			if user == "" {
				return nil, sso.ErrUnavailable
			}
			entry.source = identity.CommandID(base64.RawURLEncoding.EncodeToString(arrival))
			entry.candidate = identity.CommandID(base64.RawURLEncoding.EncodeToString(confirmation))
			entry.user = identity.UserID(user)
		}
		if _, err := identity.ParseCommandID(string(entry.source)); err != nil {
			return nil, sso.ErrUnavailable
		}
		if entry.candidate != "" {
			if _, err := identity.ParseCommandID(string(entry.candidate)); err != nil || entry.candidate == entry.source {
				return nil, sso.ErrUnavailable
			}
		}
		sources = append(sources, entry)
	}
	return sources, rows.Err()
}

func (s *ProviderService) discoverProviderDeletionIssuances(ctx context.Context, sources []providerDeletionInventorySource, limit int) (ProviderDeletionSessionCandidatePage, error) {
	var page ProviderDeletionSessionCandidatePage
	if len(sources) > limit {
		sources = sources[:limit]
		page.NextAfter = sources[limit-1].source
	}
	ids := make([]identity.CommandID, 0, len(sources))
	for _, source := range sources {
		if source.candidate != "" {
			ids = append(ids, source.candidate)
		}
	}
	confirmed := make(map[identity.CommandID]sessionpg.SSOProviderDeletionIssuanceReceipt, len(ids))
	if len(ids) != 0 {
		store, err := sessionpg.NewRepository(s.pool, s.config.Session)
		if err != nil {
			return ProviderDeletionSessionCandidatePage{}, err
		}
		receipts, err := store.ObserveSSOProviderDeletionIssuances(ctx, s.authentication.TenantID, ids)
		if err != nil {
			return ProviderDeletionSessionCandidatePage{}, err
		}
		for _, receipt := range receipts {
			confirmed[receipt.CommandID] = receipt
		}
	}
	page.Candidates = make([]ProviderDeletionSessionCandidate, 0, len(sources))
	for _, source := range sources {
		item := ProviderDeletionSessionCandidate{SourceCommandID: source.source, State: ProviderDeletionSessionUnresolved}
		if receipt, ok := confirmed[source.candidate]; ok && receipt.Purpose == source.purpose && (source.user == "" || receipt.UserID == source.user) {
			item.State, item.IssuanceCommandID = ProviderDeletionSessionIssued, source.candidate
		}
		page.Candidates = append(page.Candidates, item)
	}
	return page, nil
}
