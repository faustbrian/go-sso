package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const linkProviderDeletionSessionRevocationSQL = `INSERT INTO sso_providers.provider_deletion_session_revocation_links
 (cascade_id,generation,issuance_command_id,revocation_command_id) VALUES($1,$2::numeric,$3,$4)`

const readProviderDeletionSessionRevocationLinkSQL = `SELECT revocation_command_id
 FROM sso_providers.provider_deletion_session_revocation_links
 WHERE cascade_id=$1 AND generation=$2::numeric AND issuance_command_id=$3`

// This association is written by the original revocation Work, not by a
// recovery reader. The exact pending cascade, provider and consumer were
// already locked and the session owner's mutation succeeded in this Work.
// The coordinator commits the link with that mutation and its native receipt.
func (p *providerDeletionSessionPhase) linkCommittedSessionRevocation(ctx context.Context, w kernel.Work) error {
	issuance, err := base64.RawURLEncoding.Strict().DecodeString(string(p.issuance))
	if err != nil || len(issuance) != 16 {
		return identity.ForbiddenError{}
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(command) != 16 {
		return identity.ForbiddenError{}
	}
	n, err := w.Exec(ctx, linkProviderDeletionSessionRevocationSQL, p.rawCascade, strconv.FormatUint(p.generation, 10), issuance, command)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

// Call only inside the already-admitted deletion scope. Absence does not
// classify the original command or authorize a retry by another actor.
func (s *ProviderService) readProviderDeletionSessionRevocationLink(ctx context.Context, cascade []byte, generation uint64,
	issuance identity.CommandID,
) (identity.CommandID, error) {
	rawIssuance, err := base64.RawURLEncoding.Strict().DecodeString(string(issuance))
	if err != nil || len(rawIssuance) != 16 {
		return "", identity.ForbiddenError{}
	}
	var raw []byte
	err = s.pool.Raw().QueryRow(ctx, readProviderDeletionSessionRevocationLinkSQL,
		cascade, strconv.FormatUint(generation, 10), rawIssuance).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || command == issuance {
		return "", identity.UnavailableError{}
	}
	return command, nil
}
