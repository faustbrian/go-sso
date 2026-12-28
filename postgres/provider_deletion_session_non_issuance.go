package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionNonIssuanceQuery selects one original source from the
// provider's deletion session candidates. For SP, Login must be the original
// tenant's composed login owner with retained binding keys and admission policy.
// Leave Login nil for IdP; its native retirement row owns the terminal proof.
type ProviderDeletionSessionNonIssuanceQuery struct {
	Source          ProviderDeletionSessionSource
	SourceCommandID identity.CommandID
	Login           *ProviderLoginService
}

func (ProviderDeletionSessionNonIssuanceQuery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderDeletionSessionNonIssuanceQuery(redacted)"))
}
func (ProviderDeletionSessionNonIssuanceQuery) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderDeletionSessionNonIssuanceQuery(redacted)")
}
func (ProviderDeletionSessionNonIssuanceQuery) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSessionNonIssuanceQuery) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ObserveProviderDeletionSessionNonIssuance reads the native terminal proof
// for one source under current deletion authority and the exact pending
// session consumer contract. True proves that the retired source did not
// issue a session. False with no error is not proof: the source may be pending,
// issued, held, or unproven. An unavailable proof store returns an error.
//
// IdP requires the existing confirmation retirement migrations. This exact
// lookup does not require a page index. It does not contact a provider, retire
// custody, change a session, or acknowledge any deletion consumer.
func (s *ProviderService) ObserveProviderDeletionSessionNonIssuance(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, query ProviderDeletionSessionNonIssuanceQuery,
) (bool, error) {
	if ctx == nil || s == nil || s.pool == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) ||
		generation == 0 || query.Source.index() == "" {
		return false, sso.ErrInvalidInput
	}
	login := query.Login
	if query.Source == ProviderDeletionSessionSP {
		if login == nil || login.router == nil || login.router.pool != s.pool || login.config.TenantID != s.authentication.TenantID {
			return false, sso.ErrInvalidInput
		}
	} else if login != nil {
		return false, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(query.SourceCommandID)); err != nil {
		return false, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return false, sso.ErrInvalidInput
	}
	rawCascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.admitDelete(ctx); err != nil {
		return false, err
	}
	if _, err := s.providerDeletionInventoryScope(ctx, provider, rawCascade, generation, query.Source, ""); err != nil {
		return false, providerError(ctx, err)
	}
	var proven bool
	var err error
	if query.Source == ProviderDeletionSessionIDP {
		var rawPending [16]byte
		_, _ = base64.RawURLEncoding.Strict().Decode(rawPending[:], []byte(query.SourceCommandID))
		_, proven, err = s.prepareSAMLIDPConfirmationRetirement(ctx, nil, provider, rawCascade, query.SourceCommandID, rawPending, true)
	} else {
		proven, err = s.observeSPProviderDeletionNonIssuance(ctx, login, provider, rawCascade, query.SourceCommandID)
	}
	if err = providerError(ctx, err); err != nil && !errors.Is(err, sso.ErrForbidden) {
		return false, err
	}
	// A forbidden native proof (including missing or held custody) cannot
	// classify the source. Never confuse it with current operator denial.
	if _, err := s.admitDelete(ctx); err != nil {
		return false, err
	}
	return proven && err == nil, nil
}

func (s *ProviderService) observeSPProviderDeletionNonIssuance(ctx context.Context, login *ProviderLoginService,
	provider sso.ProviderID, rawCascade []byte, start identity.CommandID,
) (bool, error) {
	proof, terminal, err := s.prepareProviderLoginRetirement(ctx, login, provider, rawCascade, start, providerLoginRetirementObserveNonIssuance)
	if err != nil || !terminal {
		return false, err
	}
	// A conflicting positive issuance can never be downgraded to absence.
	// The absence of a receipt alone supplies no proof; the native terminal
	// callback evidence above is what establishes non-issuance.
	store, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return false, err
	}
	receipts, err := store.ObserveSSOProviderDeletionIssuances(ctx, s.authentication.TenantID, []identity.CommandID{proof.callback})
	return err == nil && len(receipts) == 0, err
}
