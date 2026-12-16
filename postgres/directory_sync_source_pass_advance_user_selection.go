package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// readPage must reopen only this original sealed start or continuation, under
// its original deadline. It must not observe a new source or select a successor.
// Advance owns authorization, provider fencing, pending custody and settlement;
// this selector reads current evidence without writing or renewing authority.
func (s *DirectoryMixedSyncService) selectDirectorySourcePassUserEffects(ctx context.Context, key directorySourcePassGeneration,
	before directorySourcePassFrontier, page scimpostgres.DirectoryUserInventoryPage, budget scim.SnapshotBudget,
	readPage func(context.Context) (scimpostgres.DirectoryUserInventoryPage, error)) ([]sso.DirectoryDelta, error) {
	if s == nil || s.core == nil || ctx == nil || readPage == nil || !validDirectoryUserInventoryPageBudget(budget) {
		return nil, sso.ErrInvalidInput
	}
	core, g := s.core, key.generation
	if key.scope.TenantID != core.scope.TenantID || key.scope.OrganizationID != core.scope.OrganizationID ||
		key.scope.ConnectionID != core.scope.ConnectionID || key.scope.ProviderID != string(g.Provider) ||
		g.State != DirectorySyncRunning || g.Mode != DirectorySyncApply || g.ProviderVersion == 0 || g.MappingVersion == 0 ||
		g.Checkpoint == ([32]byte{}) || !validDirectorySourcePassFrontier(before, core.scope.Clock.Now()) ||
		before.phase.nativeLane() != directorySourcePassUsersStart && before.phase.nativeLane() != directorySourcePassUsers ||
		!directorySourcePassPageEpoch(key, before, page.Epoch) ||
		len(page.Users) > budget.Resources ||
		!page.Complete && page.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) ||
		page.Complete && page.Terminal == (scimpostgres.DirectoryUserInventoryTerminal{}) {
		return nil, sso.ErrDirectoryReconciliation
	}
	ctx, cancel := context.WithDeadline(ctx, before.validUntil)
	defer cancel()
	// Reopen before consulting local evidence as well as afterward. Native page
	// reads fence the whole source epoch, including changes outside this page.
	if err := recheckDirectorySourcePassUserSelection(ctx, page, readPage); err != nil {
		return nil, err
	}
	mapped, err := s.mapDirectorySourcePassUserPage(key, page)
	if err != nil {
		return nil, err
	}
	local, err := core.readDirectoryUserInventoryAttribution(ctx, mapped.Source, page.Users)
	if err != nil {
		return nil, err
	}
	currentLocal, err := core.readDirectoryUserInventoryAttribution(ctx, mapped.Source, page.Users)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(local, currentLocal) {
		return nil, sso.ErrDirectoryReconciliation
	}
	if err := recheckDirectorySourcePassUserSelection(ctx, page, readPage); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var selected []sso.DirectoryDelta
	for i, child := range mapped.Children {
		user, ok := child.User()
		if !ok {
			return nil, sso.ErrDirectoryReconciliation
		}
		attribution := currentLocal[i]
		switch user.Action {
		case scimorganization.DirectoryUserAdmit:
			source := scimpostgres.DirectoryUserObservation{State: page.Users[i].State, Revision: page.Users[i].Revision}
			report := classifyDirectoryUserDrift(source, attribution)
			switch report.Kind {
			case scimorganization.DirectoryMembershipDriftMissingSourceGrant:
				// Organization's requireCurrentDirectoryMember deliberately
				// refuses adoption of a local-only member incarnation. Preserve
				// that proved active membership rather than proposing a grant.
				preservedLocal := source.State == scimpostgres.DirectoryMembershipUserActive &&
					attribution.Membership.Member.Active && attribution.Local && !attribution.OtherSource &&
					!attribution.Membership.ContributionActive
				if preservedLocal {
					continue
				}
				selected = append(selected, mapped.Source.Deltas[i])
			case scimorganization.DirectoryMembershipDriftInSync:
			default:
				return nil, sso.ErrDirectoryReconciliation
			}
		case scimorganization.DirectoryUserWithdrawInactive, scimorganization.DirectoryUserWithdrawDeleted:
			// Discovery's selectDiscoveredWithdrawalEntries checks the exact
			// source contribution, independently of effective/local membership.
			if attribution.Membership.ContributionActive {
				selected = append(selected, mapped.Source.Deltas[i])
			}
		default:
			return nil, sso.ErrDirectoryReconciliation
		}
	}
	return selected, nil
}

func recheckDirectorySourcePassUserSelection(ctx context.Context, original scimpostgres.DirectoryUserInventoryPage,
	readPage func(context.Context) (scimpostgres.DirectoryUserInventoryPage, error)) error {
	current, err := readPage(ctx)
	if err != nil {
		return providerError(ctx, err)
	}
	// The native owner may reconstruct opaque custody. Compare source content
	// and exhaustion, not randomized sealed encodings or private pointer identity.
	if current.Epoch != original.Epoch || current.Complete != original.Complete || !slices.Equal(current.Users, original.Users) ||
		!current.Complete && current.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) ||
		current.Complete && current.Terminal == (scimpostgres.DirectoryUserInventoryTerminal{}) {
		return sso.ErrDirectoryReconciliation
	}
	return nil
}

func (s *DirectoryMixedSyncService) mapDirectorySourcePassUserPage(key directorySourcePassGeneration,
	page scimpostgres.DirectoryUserInventoryPage) (scimorganization.DirectoryMixedBatch, error) {
	zero := scimorganization.DirectoryMixedBatch{}
	g := key.generation
	batch := sso.DirectoryDeltaBatch{TenantID: key.scope.TenantID, OrganizationID: key.scope.OrganizationID, ProviderID: g.Provider,
		ConnectionID: key.scope.ConnectionID, Generation: g.Number, MappingVersion: g.MappingVersion, PredecessorCheckpoint: g.Checkpoint}
	previous := ""
	for _, entry := range page.Users {
		if entry.ResourceID <= previous || entry.UserID == "" || entry.Revision == "" || entry.Generation == 0 || entry.CommandID == "" {
			return zero, sso.ErrDirectoryReconciliation
		}
		previous = entry.ResourceID
		id, err := directorySourcePassUserChildCommandID(key, entry)
		if err != nil {
			return zero, err
		}
		var delta sso.DirectoryDelta
		switch entry.State {
		case scimpostgres.DirectoryMembershipUserActive:
			delta, err = sso.NewDirectoryUserAdmissionDelta(id, entry.ResourceID, string(entry.Revision))
		case scimpostgres.DirectoryMembershipUserInactive:
			delta, err = sso.NewDirectoryUserDeprovisionDelta(id, entry.ResourceID, string(entry.Revision), sso.DirectoryUserInactive)
		case scimpostgres.DirectoryMembershipUserDeleted:
			delta, err = sso.NewDirectoryUserDeprovisionDelta(id, entry.ResourceID, string(entry.Revision), sso.DirectoryUserDeleted)
		default:
			return zero, sso.ErrDirectoryReconciliation
		}
		if err != nil {
			return zero, sso.ErrDirectoryReconciliation
		}
		batch.Deltas = append(batch.Deltas, delta)
	}
	if len(batch.Deltas) == 0 {
		return scimorganization.DirectoryMixedBatch{Source: batch}, nil
	}
	mapped, err := s.mapping.MapDirectoryMixedDelta(batch)
	if err != nil || len(mapped.Children) != len(page.Users) || len(mapped.Source.Deltas) != len(page.Users) {
		return zero, sso.ErrDirectoryReconciliation
	}
	for i, child := range mapped.Children {
		entry := page.Users[i]
		user, ok := child.User()
		source := scimpostgres.DirectoryUserObservation{State: entry.State, Revision: entry.Revision}
		if !ok || user.UserID != entry.UserID || user.ResourceID != entry.ResourceID ||
			!matchesDirectoryUserObservation(user, source) {
			return zero, sso.ErrDirectoryReconciliation
		}
	}
	return mapped, nil
}

func directorySourcePassUserChildCommandID(key directorySourcePassGeneration, entry scimpostgres.DirectoryUserInventoryEntry) (identity.CommandID, error) {
	advance, err := directorySourcePassAdvanceCommandID(key.scope, key.generation.ID, key.generation.Version)
	if err != nil {
		return "", err
	}
	framed := []byte("sso/directory-source-pass-user-child/v1\x00")
	for _, value := range []string{string(advance), strconv.FormatUint(key.generation.MappingVersion, 10), entry.ResourceID,
		string(entry.UserID), string(entry.Revision), strconv.Itoa(int(entry.State)), strconv.FormatUint(entry.Generation, 10), string(entry.CommandID)} {
		framed = binary.BigEndian.AppendUint64(framed, uint64(len(value)))
		framed = append(framed, value...)
	}
	defer clear(framed)
	digest := sha256.Sum256(framed)
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
}
