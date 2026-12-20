package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// This package-private store is not a DomainChallengeStore or proof observer.
// The generation-bound Organization final-Work consumer is a separate required
// composition boundary. No service may disclose or mount this profile yet.
type domainChallengeGenerationStore struct {
	pool   *database.Pool
	claims *organizationpg.Repository
	config Config
}

func newDomainChallengeGenerationStore(ctx context.Context, pool *database.Pool, config Config) (*domainChallengeGenerationStore, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || config.MaximumDuration > 5*time.Second {
		return nil, sso.ErrInvalidInput
	}
	if _, err := NewStore(pool, config); err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	var installed bool
	if err := pool.Raw().QueryRow(bounded, `SELECT
 to_regclass('sso.domain_challenge_generation_history') IS NOT NULL AND
 to_regclass('sso.domain_challenge_generation_slots') IS NOT NULL`).Scan(&installed); err != nil {
		return nil, storeError(bounded, err)
	}
	if !installed {
		return nil, sso.ErrUnavailable
	}
	claims, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: config.MaximumDuration})
	if err != nil {
		return nil, err
	}
	return &domainChallengeGenerationStore{pool: pool, claims: claims, config: config}, nil
}

func (*domainChallengeGenerationStore) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.domainChallengeGenerationStore(redacted)"))
}

type domainGenerationBinding identity.CommandBinding
type domainChallengeGenerationPrepared struct {
	Binding             domainGenerationBinding
	Intent              kernel.SSODomainChallengeIntent
	Digest              [32]byte
	IssuedAt, ExpiresAt time.Time
	Ciphertext          []byte
	Native              *domainChallengeNativeCustody `json:",omitempty"`
}

func (domainChallengeGenerationPrepared) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.domainChallengeGenerationPrepared(redacted)"))
}

// prepare seals only outside Work. The native contributor must retain the
// returned complete bytes as its original FeaturePreparationOutput; stage
// authenticates those exact bytes before taking the selected slot.
func (s *domainChallengeGenerationStore) prepare(ctx context.Context, command identity.Command, digest [32]byte,
	issued, expires time.Time, capability []byte,
) ([]byte, error) {
	return s.prepareNative(ctx, command, digest, issued, expires, capability, nil)
}

func (s *domainChallengeGenerationStore) prepareNative(ctx context.Context, command identity.Command, digest [32]byte,
	issued, expires time.Time, capability []byte, native *domainChallengeNativeCustody,
) ([]byte, error) {
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if s == nil || s.pool == nil || s.claims == nil || s.config.Envelope == nil || ctx == nil || !ok || digest == ([32]byte{}) || len(capability) == 0 || len(capability) > 16<<10 ||
		issued.IsZero() || !issued.Equal(issued.UTC().Truncate(time.Microsecond)) ||
		!expires.Equal(expires.UTC().Truncate(time.Microsecond)) || !expires.After(issued) || expires.Sub(issued) > 24*time.Hour {
		return nil, sso.ErrInvalidInput
	}
	p := domainChallengeGenerationPrepared{Binding: domainGenerationBinding(spec.Binding), Intent: intent, Digest: digest,
		IssuedAt: issued, ExpiresAt: expires, Native: native}
	aad, err := domainChallengeGenerationContext(p)
	if err != nil {
		return nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	sealed, err := s.config.Envelope.Encrypt(bounded, envelope.EncryptRequest{Plaintext: capability,
		KeyReference: s.config.KeyReference, Context: aad})
	if err != nil {
		return nil, storeError(bounded, err)
	}
	p.Ciphertext, err = sealed.MarshalBinary()
	if err != nil || len(p.Ciphertext) > 65536 {
		return nil, sso.ErrUnavailable
	}
	return json.Marshal(p)
}

func domainChallengeGenerationContext(p domainChallengeGenerationPrepared) (envelope.Context, error) {
	b := identity.CommandBinding(p.Binding)
	intent, err := json.Marshal(struct {
		Binding             domainGenerationBinding
		Intent              kernel.SSODomainChallengeIntent
		Digest              [32]byte
		IssuedAt, ExpiresAt time.Time
		Native              *domainChallengeNativeCustody `json:",omitempty"`
	}{p.Binding, p.Intent, p.Digest, p.IssuedAt, p.ExpiresAt, p.Native})
	if err != nil || b.ValidateFor(kernel.SSODomainChallengeOperation()) != nil {
		return envelope.Context{}, sso.ErrInvalidInput
	}
	commitment := sha256.Sum256(intent)
	return envelope.NewContext(map[string]string{"owner": "sso/domain-challenge-generation/v1",
		"binding": fmt.Sprintf("%x", commitment)})
}

func domainChallengeGenerationSuccessor(current *kernel.SSODomainChallengeIntent, next kernel.SSODomainChallengeIntent) error {
	if current == nil {
		if next.Generation == 1 {
			return nil
		}
		return sso.ErrConflict
	}
	if current.Generation == math.MaxUint64 || next.Generation != current.Generation+1 ||
		current.OrganizationID != next.OrganizationID || current.ClaimID != next.ClaimID || current.Domain != next.Domain ||
		current.OwnershipVersion != next.OwnershipVersion || current.ClaimVersion != next.ClaimVersion {
		return sso.ErrConflict
	}
	return nil
}

// stage borrows only the contributor's current native Work. It cannot reserve,
// commit, reveal a capability or manufacture a successful receipt. Its caller
// owns the original session/management fences before this claim/storage fence.
func (s *domainChallengeGenerationStore) stage(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor,
	command identity.Command, claim organization.DomainClaim, wire []byte,
) error {
	if s == nil || s.pool == nil || s.claims == nil || ctx == nil || owner == nil || len(wire) == 0 || len(wire) > 96<<10 {
		return sso.ErrInvalidInput
	}
	var p domainChallengeGenerationPrepared
	if json.Unmarshal(wire, &p) != nil {
		return sso.ErrForbidden
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, wire) || len(p.Ciphertext) == 0 || len(p.Ciphertext) > 65536 || p.Digest == ([32]byte{}) {
		return sso.ErrForbidden
	}
	intent, ok := kernel.SSODomainChallengeCommandIntent(command)
	spec, _ := command.Feature()
	if !ok || p.Intent != intent || identity.CommandBinding(p.Binding) != spec.Binding ||
		p.IssuedAt.IsZero() || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 24*time.Hour {
		return sso.ErrForbidden
	}
	if err := w.RequireSSODomainChallenge(ctx, owner, command, intent); err != nil {
		return err
	}
	if err := s.claims.RequireSSODomainChallengeClaim(ctx, w, owner, command, intent, claim); err != nil {
		return err
	}
	binding, fingerprint, execution, err := w.FeatureCommandIdentity(owner)
	if err != nil || binding != spec.Binding {
		return sso.ErrForbidden
	}
	original, preparation, err := w.FeaturePreparationOutput(owner)
	defer clear(original)
	if err != nil || preparation == 0 || preparation > execution || !bytes.Equal(original, wire) {
		return sso.ErrForbidden
	}
	// Legacy observations are generation-free and cannot safely join this
	// profile. This refusal is necessary but does not replace the still
	// unconfigured generation-bound Organization final-Work consumer.
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM sso.domain_challenges
 WHERE tenant_id=$1 AND organization_id=$2 AND claim_id=$3)`,
		string(binding.TenantID), intent.OrganizationID, intent.ClaimID)
	var legacy bool
	if err := oneDomainChallengeGenerationRow(rows, err, &legacy); err != nil {
		return err
	}
	if legacy {
		return sso.ErrConflict
	}
	current, err := s.lockSlot(ctx, w, binding.TenantID, intent)
	if err != nil {
		return err
	}
	if err := domainChallengeGenerationSuccessor(current, intent); err != nil {
		return err
	}
	hash := sha256.Sum256(wire)
	query := `INSERT INTO sso.domain_challenge_generation_history
 (tenant_id,organization_id,claim_id,ownership_version,claim_version,canonical_domain,generation,method,
 actor_id,command_id,fingerprint,preparation_generation,execution_generation,challenge_digest,
 capability_envelope,preparation_digest,issued_at,expires_at)
 SELECT $1,$2,$3,$4::numeric,$5::numeric,$6,$7::numeric,$8,$9,$10,$11,$12::numeric,$13::numeric,$14,$15,$16,$17,$18
 WHERE clock_timestamp()>=$17::timestamptz AND clock_timestamp()<$18::timestamptz`
	arguments := []any{
		string(binding.TenantID), intent.OrganizationID, intent.ClaimID, strconv.FormatUint(intent.OwnershipVersion, 10),
		strconv.FormatUint(intent.ClaimVersion, 10), intent.Domain, strconv.FormatUint(intent.Generation, 10), intent.Method,
		string(binding.UserID), string(binding.CommandID), fingerprint[:], strconv.FormatUint(preparation, 10),
		strconv.FormatUint(execution, 10), p.Digest[:], p.Ciphertext, hash[:], p.IssuedAt, p.ExpiresAt}
	if intent.ProviderID != "" {
		query = `INSERT INTO sso.domain_challenge_generation_history
 (tenant_id,organization_id,claim_id,ownership_version,claim_version,canonical_domain,generation,method,
 actor_id,command_id,fingerprint,preparation_generation,execution_generation,challenge_digest,
 capability_envelope,preparation_digest,issued_at,expires_at,provider_id,provider_version)
 SELECT $1,$2,$3,$4::numeric,$5::numeric,$6,$7::numeric,$8,$9,$10,$11,$12::numeric,$13::numeric,$14,$15,$16,$17,$18,$19,$20::numeric
 WHERE clock_timestamp()>=$17::timestamptz AND clock_timestamp()<$18::timestamptz`
		arguments = append(arguments, intent.ProviderID, strconv.FormatUint(intent.ProviderVersion, 10))
	}
	n, err := w.Exec(ctx, query, arguments...)
	if err != nil {
		return err
	}
	if n != 1 {
		return sso.ErrConflict
	}
	if current == nil {
		n, err = w.Exec(ctx, `INSERT INTO sso.domain_challenge_generation_slots
 (tenant_id,organization_id,claim_id,ownership_version,claim_version,canonical_domain,generation)
 VALUES($1,$2,$3,$4::numeric,$5::numeric,$6,1)`, string(binding.TenantID), intent.OrganizationID, intent.ClaimID,
			strconv.FormatUint(intent.OwnershipVersion, 10), strconv.FormatUint(intent.ClaimVersion, 10), intent.Domain)
	} else {
		n, err = w.Exec(ctx, `UPDATE sso.domain_challenge_generation_slots SET generation=$4::numeric
 WHERE tenant_id=$1 AND organization_id=$2 AND claim_id=$3 AND generation=$5::numeric`,
			string(binding.TenantID), intent.OrganizationID, intent.ClaimID, strconv.FormatUint(intent.Generation, 10),
			strconv.FormatUint(current.Generation, 10))
	}
	if err != nil {
		return err
	}
	if n != 1 {
		return sso.ErrConflict
	}
	return nil
}

func oneDomainChallengeGenerationRow(rows *kernel.WorkRows, err error, values ...any) error {
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return sso.ErrForbidden
	}
	if err := rows.Scan(values...); err != nil {
		return err
	}
	if rows.Next() {
		return sso.ErrUnavailable
	}
	return rows.Err()
}

func (s *domainChallengeGenerationStore) lockSlot(ctx context.Context, w kernel.Work, tenant identity.TenantID,
	next kernel.SSODomainChallengeIntent,
) (*kernel.SSODomainChallengeIntent, error) {
	rows, err := w.Query(ctx, `SELECT ownership_version::text,claim_version::text,canonical_domain,generation::text
 FROM sso.domain_challenge_generation_slots WHERE tenant_id=$1 AND organization_id=$2 AND claim_id=$3 FOR UPDATE`,
		string(tenant), next.OrganizationID, next.ClaimID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	current := kernel.SSODomainChallengeIntent{OrganizationID: next.OrganizationID, ClaimID: next.ClaimID}
	var ownership, claim, generation string
	if err := rows.Scan(&ownership, &claim, &current.Domain, &generation); err != nil {
		return nil, err
	}
	for _, v := range []struct {
		text   string
		target *uint64
	}{
		{ownership, &current.OwnershipVersion}, {claim, &current.ClaimVersion}, {generation, &current.Generation},
	} {
		value, err := strconv.ParseUint(v.text, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != v.text {
			return nil, sso.ErrUnavailable
		}
		*v.target = value
	}
	if rows.Next() {
		return nil, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &current, nil
}
