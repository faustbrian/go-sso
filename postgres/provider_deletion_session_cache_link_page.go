package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

type providerDeletionSessionCacheRevocationLink struct {
	IssuanceCommandID   identity.CommandID
	RevocationCommandID identity.CommandID
}

const providerDeletionSessionCacheRevocationFirstPageSQL = `SELECT issuance_command_id,revocation_command_id
 FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session'
 ORDER BY issuance_command_id LIMIT $3`

const providerDeletionSessionCacheRevocationAfterPageSQL = `SELECT issuance_command_id,revocation_command_id
 FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session'
 AND issuance_command_id>$3
 ORDER BY issuance_command_id LIMIT $4`

const providerDeletionSessionCacheRevocationCursorSQL = `SELECT issuance_command_id,revocation_command_id
 FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session'
 AND issuance_command_id=$3`

// The caller has established current exact deletion authority, the applied
// session proof and protected, frozen links. This read supplies only native
// target lineage; it cannot establish issuance, revocation or cache completion
// (LIFECYCLE_CASCADES: generation-bound consumer acknowledgements).
func (s *ProviderService) readProviderDeletionSessionCacheRevocationPage(ctx context.Context, raw []byte, generation uint64,
	after identity.CommandID, limit uint16,
) ([]providerDeletionSessionCacheRevocationLink, identity.CommandID, error) {
	var zero [16]byte
	if ctx == nil || s == nil || s.pool == nil || len(raw) != 16 || bytes.Equal(raw, zero[:]) ||
		generation == 0 || limit == 0 || limit > 64 {
		return nil, "", sso.ErrInvalidInput
	}
	var rawAfter []byte
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return nil, "", sso.ErrInvalidInput
		}
		rawAfter, _ = base64.RawURLEncoding.Strict().DecodeString(string(after))
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	generationText := strconv.FormatUint(generation, 10)
	var cursorRevocation identity.CommandID
	if after != "" {
		var issuance, revocation []byte
		err := s.pool.Raw().QueryRow(ctx, providerDeletionSessionCacheRevocationCursorSQL,
			raw, generationText, rawAfter).Scan(&issuance, &revocation)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", sso.ErrInvalidInput
		}
		if err != nil {
			return nil, "", err
		}
		link, err := providerDeletionSessionCacheLink(issuance, revocation)
		if err != nil || link.IssuanceCommandID != after {
			return nil, "", sso.ErrUnavailable
		}
		cursorRevocation = link.RevocationCommandID
	}

	// Distinct first/after statements retain the primary key's exact
	// cascade/generation prefix and native BYTEA cursor bounds. The extra
	// row proves continuation without an unbounded count or source scan.
	statement := providerDeletionSessionCacheRevocationFirstPageSQL
	bindings := []any{raw, generationText, int32(limit) + 1}
	if after != "" {
		statement = providerDeletionSessionCacheRevocationAfterPageSQL
		bindings = []any{raw, generationText, rawAfter, int32(limit) + 1}
	}
	rows, err := s.pool.Raw().Query(ctx, statement, bindings...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	return readProviderDeletionSessionCacheRevocationLinks(rows, rawAfter, cursorRevocation, limit)
}

func readProviderDeletionSessionCacheRevocationLinks(rows pgx.Rows, after []byte, cursorRevocation identity.CommandID,
	limit uint16,
) ([]providerDeletionSessionCacheRevocationLink, identity.CommandID, error) {
	links := make([]providerDeletionSessionCacheRevocationLink, 0, int(limit)+1)
	seen := make(map[identity.CommandID]struct{}, int(limit)+2)
	if cursorRevocation != "" {
		seen[cursorRevocation] = struct{}{}
	}
	var previous [16]byte
	copy(previous[:], after)
	for rows.Next() {
		if len(links) == int(limit)+1 {
			return nil, "", sso.ErrUnavailable
		}
		var issuance, revocation []byte
		if err := rows.Scan(&issuance, &revocation); err != nil {
			return nil, "", err
		}
		link, err := providerDeletionSessionCacheLink(issuance, revocation)
		if err != nil || bytes.Compare(issuance, previous[:]) <= 0 {
			return nil, "", sso.ErrUnavailable
		}
		if _, duplicate := seen[link.RevocationCommandID]; duplicate {
			return nil, "", sso.ErrUnavailable
		}
		seen[link.RevocationCommandID] = struct{}{}
		copy(previous[:], issuance)
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(links) > int(limit) {
		return links[:limit], links[limit-1].IssuanceCommandID, nil
	}
	return links, "", nil
}

func providerDeletionSessionCacheLink(issuance, revocation []byte) (providerDeletionSessionCacheRevocationLink, error) {
	var zero providerDeletionSessionCacheRevocationLink
	if len(issuance) != 16 || len(revocation) != 16 {
		return zero, sso.ErrUnavailable
	}
	issuanceID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(issuance))
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	revocationID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(revocation))
	if err != nil || revocationID == issuanceID {
		return zero, sso.ErrUnavailable
	}
	return providerDeletionSessionCacheRevocationLink{IssuanceCommandID: issuanceID, RevocationCommandID: revocationID}, nil
}
