//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Lose the final callback COMMIT request after actual vault/session Apply.
// Only that real pending lease is expired: no generation, receipt, output,
// claim, fingerprint, vault row or successful outcome is fabricated.
func completeNativeOIDCLocalDispositionTakeover(t *testing.T, x nativeCallbackJourneyFixture) ssopg.ProviderLoginCallbackResult {
	t.Helper()
	f := x.start.enable.f
	pool, fault := providerLossPool(t, f, "INSERT INTO sso_providers.provider_login_token_sets")
	fault.beforeCommit.Store(true)
	router, err := ssopg.NewProviderRouter(pool, ssopg.ProviderRouterConfig{
		Clock: x.start.enable.config.Clock, Envelope: x.start.enable.config.Envelope,
		MaximumDuration: 3 * time.Second, Lifetime: 8 * time.Second, PolicyVersion: 1, MaximumProviders: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := ssopg.NewProviderLoginService(router, x.start.config)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := ssopg.NewProviderLoginCompletionService(start, x.completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := completion.SigninCallback(f.ctx, x.request)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) ||
		lost.Completion.Validate() != nil || lost.Completion.Outcome != identity.CommitOutcomeUnknown || unknown.CommandID == "" ||
		lost.Completion.Binding.CommandID != unknown.CommandID || x.posts.Load() != 1 {
		t.Fatal("actual callback precommit loss did not retain its original native command", err)
	}
	raw := nativeSAMLRetirementIDBytes(t, string(unknown.CommandID))
	var original, current string
	var ciphertextDigest []byte
	var noDeposit bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT j.preparation_started_generation::text,j.generation::text,
 sha256(j.preparation_ciphertext),NOT EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v
  WHERE v.tenant_id=j.tenant_id AND v.origin_command_id=j.command_id)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.command_id=$2
 AND j.purpose='identity.sso.oidc-callback' AND j.state='pending'
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND j.preparation_started_generation=j.generation AND j.preparation_ciphertext IS NOT NULL`,
		string(x.start.config.TenantID), raw).Scan(&original, &current, &ciphertextDigest, &noDeposit); err != nil || len(ciphertextDigest) != 32 || !noDeposit {
		t.Fatal("retain the genuine original encrypted output and rolled-back deposit", err)
	}
	defer clear(ciphertextDigest)
	changed, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 microsecond'
 WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.sso.oidc-callback' AND state='pending'
 AND generation=$3::numeric AND preparation_started_generation=$4::numeric
 AND preparation_ciphertext_generation=$4::numeric AND sha256(preparation_ciphertext)=$5`,
		string(x.start.config.TenantID), raw, current, original, ciphertextDigest)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("expire only the actual retained callback lease", err)
	}
	return resumeNativeOIDCLocalDispositionTakeover(t, x, lost, original, current)
}

func resumeNativeOIDCLocalDispositionTakeover(t *testing.T, x nativeCallbackJourneyFixture,
	lost ssopg.ProviderLoginCallbackResult, original, previous string,
) ssopg.ProviderLoginCallbackResult {
	t.Helper()
	before, err := strconv.ParseUint(previous, 10, 64)
	if err != nil || before == ^uint64(0) {
		t.Fatal("observe the genuine original execution generation", err)
	}
	resumed, err := x.completion.SigninCallback(x.start.enable.f.ctx, x.request)
	if err != nil || resumed.Completion.Validate() != nil || resumed.Completion.Outcome != identity.CommitOutcomeCommitted ||
		resumed.Completion.Binding != lost.Completion.Binding || x.posts.Load() != 1 {
		t.Fatal("resume the exact retained native output without another protocol exchange", err)
	}
	var exact bool
	if err := x.start.enable.f.pool.Raw().QueryRow(x.start.enable.f.ctx, `SELECT
 j.state='committed' AND j.terminal_class='committed'
 AND j.generation=$3::numeric AND j.preparation_started_generation=$4::numeric
 AND v.callback_generation=$4::numeric AND v.callback_generation<>j.generation
 AND j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND v.start_command_id=l.start_command_id AND v.callback_command_id=l.callback_command_id
 AND l.completed_at IS NOT NULL AND v.token_ciphertext IS NOT NULL
 FROM identity.commands j JOIN sso_providers.provider_login_token_sets v
 ON v.tenant_id=j.tenant_id AND v.origin_command_id=j.command_id
 JOIN sso_providers.login_transactions l ON (l.tenant_id,l.start_command_id,l.callback_command_id)=
 (v.tenant_id,v.start_command_id,v.callback_command_id)
 WHERE j.tenant_id=$1 AND j.command_id=$2 AND j.purpose='identity.sso.oidc-callback'`,
		string(x.start.config.TenantID), nativeSAMLRetirementIDBytes(t, string(resumed.Completion.Binding.CommandID)),
		strconv.FormatUint(before+1, 10), original).Scan(&exact); err != nil || !exact {
		t.Fatal("native takeover must preserve original preparation provenance separately from its later committed execution", err)
	}
	return resumed
}
