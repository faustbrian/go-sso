//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func installSSOAnonymizationHistory(t *testing.T, f *orgFixture) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: f.history, Version: 2100}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 2101, ValidationVersion: 2102}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 2103}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(f.history):] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the kernel user-anonymization history", step.Version(), err)
		}
	}
}

// seedSSOAnonymizationAdmission stages the retained committed anonymization
// journal and pending cascade with a frozen "sso" consumer, as the kernel's
// admission leaves them. Real admission runs in go-identity.
func seedSSOAnonymizationAdmission(t *testing.T, f *orgFixture, tenant identity.TenantID, user identity.UserID) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte("\xa4\x65class\x69lifecycle\x65index\x00\x67profile\x75identity-effect-id-v1\x6acommand_id\x76" + string(command))
	event := sha256.Sum256(frame)
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`, raw, string(tenant)); err != nil {
		t.Fatal("seed the committed anonymization journal", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,
 privacy_epoch=privacy_epoch+1,privacy_disposition='anonymization-pending' WHERE tenant_id=$1 AND user_id=$2`, string(tenant), string(user)); err != nil {
		t.Fatal("stage the pending subject", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('01',32),'hex'),
 version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,
 legal_hold,legal_hold_version,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'sso',1,decode(repeat('41',32),'hex') FROM admitted`, string(tenant), string(user), string(cascade), raw, hex.EncodeToString(event[:])); err != nil {
		t.Fatal("seed the pending cascade with its frozen sso consumer", err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
}

func ssoAnonymizationConfig(t *testing.T) ssopg.SSOAnonymizationConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.SSOAnonymizationConfig{Schema: "sso_providers", ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte(bytes.Repeat([]byte{0x41}, 32))},
		RetentionPolicyVersion: 7, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key}, MaximumDuration: 4 * time.Second}
}

// A cascade admitted before the SSO acknowledgement table exists (already in
// flight) completes once the host installs it: a hold erases nothing; the
// applied consumer erases the user's real token set with the cascade as its
// source and records one signed applied acknowledgement in the same
// transaction; repeats return the original and the record is immutable.
func TestNativeSSOAnonymizationErasesTokensAndAcknowledgesOnce(t *testing.T) {
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	completed, err := x.completion.SigninCallback(f.ctx, x.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deposit real token custody", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	for _, source := range []migrations.Source{
		ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001},
		ssopg.ProviderTokenErasureMigrationSource{Version: 2002, ValidationVersion: 2003},
	} {
		if err := applyProviderMigration(t, f, source); err != nil {
			t.Fatal(err)
		}
	}
	installSSOAnonymizationHistory(t, f)
	tenant, callback := string(x.start.config.TenantID), string(completed.Completion.Binding.CommandID)
	before := readProviderTokenRow(t, f, tenant, callback)
	scope := seedSSOAnonymizationAdmission(t, f, x.start.config.TenantID, identity.UserID(before.user))
	early, err := ssopg.NewSSOAnonymization(f.pool, ssoAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := early.Complete(f.ctx, scope); err == nil {
		t.Fatal("completion succeeded without its acknowledgement table")
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a failed acknowledgement left the erasure committed")
	}
	if err := applyProviderMigration(t, f, ssopg.UserAnonymizeSSOAcknowledgementMigrationSource{Schema: "sso_providers", Version: 2104}); err != nil {
		t.Fatal("install the SSO acknowledgement after the cascade was admitted", err)
	}
	worker, err := ssopg.NewSSOAnonymization(f.pool, ssoAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	// Before any acknowledgement the completion source reports the kernel's
	// retryable pending class with the sso sentinel.
	pendingTx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, pendingErr := worker.ReadUserAnonymizeSSOCompletion(f.ctx, pendingTx, scope)
	_ = pendingTx.Rollback(f.ctx)
	if !errors.Is(pendingErr, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(pendingErr, ssopg.ErrSSOAnonymizationPending) {
		t.Fatal("an unacknowledged scope was not reported pending", pendingErr)
	}
	if _, err := worker.Status(f.ctx, scope); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an unacknowledged scope reported an acknowledgement", err)
	}
	skip, err := ssopg.NewSSOAnonymizationNotApplicable(f.pool, ssoAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := skip.Complete(f.ctx, scope); !errors.Is(err, sso.ErrConflict) || got.Acknowledgement.Valid() {
		t.Fatal("not_applicable acknowledged a user whose token custody is retained", err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a refused not_applicable changed custody")
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END WHERE tenant_id=$1 AND user_id=$2`, tenant, before.user, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(true)
	if got, err := worker.Complete(f.ctx, scope); err != nil || got.State != ssopg.SSOAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a hold did not leave the scope pending", err)
	}
	if row := readProviderTokenRow(t, f, tenant, callback); row.disposition != "retained" {
		t.Fatal("a held scope erased token custody")
	}
	setHold(false)
	got, err := worker.Complete(f.ctx, scope)
	if err != nil || got.State != ssopg.SSOAnonymizationApplied || !got.Acknowledgement.Valid() {
		t.Fatal("the applied consumer did not acknowledge", err)
	}
	r := got.Acknowledgement.Record()
	if r.ConsumerID != "sso" || r.CascadeID != scope.CascadeID || r.Generation != 1 || r.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the acknowledgement bound another scope or status")
	}
	after := readProviderTokenRow(t, f, tenant, callback)
	cascade, _ := base64.RawURLEncoding.DecodeString(string(scope.CascadeID))
	if after.disposition != "erased" || after.reason != "user-anonymized" || !bytes.Equal(after.source, cascade) ||
		!bytes.Equal(after.digest, before.digest) || after.account != before.account || after.subject != before.subject {
		t.Fatal("anonymization did not crypto-erase the user's token set with the cascade as source")
	}
	repeated, err := worker.Complete(f.ctx, scope)
	if err != nil || repeated.State != ssopg.SSOAnonymizationApplied || repeated.Acknowledgement.Record() != r {
		t.Fatal("a repeat did not return the original acknowledgement", err)
	}
	status, err := worker.Status(f.ctx, scope)
	if err != nil || status.Acknowledgement.Record() != r {
		t.Fatal("status did not return the original acknowledgement", err)
	}
	// The kernel application reads the same stored acknowledgement through
	// the completion source, inside its own transaction, without signing.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	source, err := worker.ReadUserAnonymizeSSOCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if err != nil || source.Record() != r {
		t.Fatal("the completion source did not return the original acknowledgement", err)
	}
	// A hold placed after the acknowledgement does not hide it.
	setHold(true)
	if held, err := worker.Complete(f.ctx, scope); err != nil || held.State != ssopg.SSOAnonymizationApplied || held.Acknowledgement.Record() != r {
		t.Fatal("a later hold replaced the recorded acknowledgement", held.State, err)
	}
	setHold(false)
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM sso_providers.sso_user_anonymize_acknowledgements`); err == nil {
		t.Fatal("the acknowledgement record was deletable")
	}
	wrong := scope
	wrong.Generation++
	if _, err := worker.Complete(f.ctx, wrong); err == nil {
		t.Fatal("a foreign generation was acknowledged")
	}
}

// A host without SSO token custody acknowledges not_applicable from only the
// acknowledgement table; the applied consumer refuses to read it as applied.
func TestNativeSSOAnonymizationNotApplicableWithoutTokenSchema(t *testing.T) {
	f, _, _ := newProviderFixtureForTenant(t, "org-test-basic", false)
	installSSOAnonymizationHistory(t, f)
	if err := applyProviderMigration(t, f, ssopg.UserAnonymizeSSOAcknowledgementMigrationSource{Schema: "identity", Version: 2104}); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM identity.users WHERE tenant_id='org-test-basic' ORDER BY user_id LIMIT 1`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	scope := seedSSOAnonymizationAdmission(t, f, "org-test-basic", identity.UserID(user))
	config := ssoAnonymizationConfig(t)
	config.Schema = "identity"
	worker, err := ssopg.NewSSOAnonymizationNotApplicable(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	got, err := worker.Complete(f.ctx, scope)
	if err != nil || got.State != ssopg.SSOAnonymizationNotApplicable || got.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("the host without SSO did not acknowledge not_applicable", err)
	}
	if status, err := worker.Status(f.ctx, scope); err != nil || status.Acknowledgement.Record() != got.Acknowledgement.Record() {
		t.Fatal("not_applicable status changed", err)
	}
	applied, err := ssopg.NewSSOAnonymization(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applied.Status(f.ctx, scope); err == nil {
		t.Fatal("an applied reader accepted a not_applicable acknowledgement")
	}
}

// A role that cannot use an existing sso_providers schema cannot see whether
// token custody is retained, so not_applicable fails closed instead of
// reading the host as one without SSO.
func TestNativeSSOAnonymizationNotApplicableFailsClosedWithoutSchemaUsage(t *testing.T) {
	f, _, _ := newProviderFixtureForTenant(t, "org-test-basic", false)
	installSSOAnonymizationHistory(t, f)
	if err := applyProviderMigration(t, f, ssopg.UserAnonymizeSSOAcknowledgementMigrationSource{Schema: "identity", Version: 2104}); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM identity.users WHERE tenant_id='org-test-basic' ORDER BY user_id LIMIT 1`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	scope := seedSSOAnonymizationAdmission(t, f, "org-test-basic", identity.UserID(user))
	suffix, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	role := "sso_na_probe_" + strings.ToLower(strings.ReplaceAll(string(suffix), "-", "_"))
	quoted := pgx.Identifier{role}.Sanitize()
	// Hosted fixtures authenticate by password, so the probe role gets a
	// random one of its own rather than relying on trust authentication.
	secret, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	password := string(secret)
	for _, statement := range []string{
		`CREATE ROLE ` + quoted + ` LOGIN PASSWORD '` + password + `'`,
		// Every schema but sso_providers, so only the SSO custody check fails.
		`DO $$DECLARE n text; BEGIN FOR n IN SELECT nspname FROM pg_catalog.pg_namespace
 WHERE nspname NOT LIKE 'pg\_%' AND nspname NOT IN ('information_schema','sso_providers') LOOP
 EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', n, '` + role + `');
 EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA %I TO %I', n, '` + role + `');
 END LOOP; END $$`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
			t.Fatal("provision the probe role", err)
		}
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_, _ = f.pool.Raw().Exec(cleanup, `REASSIGN OWNED BY `+quoted+` TO CURRENT_USER`)
		_, _ = f.pool.Raw().Exec(cleanup, `DROP OWNED BY `+quoted)
		_, _ = f.pool.Raw().Exec(cleanup, `DROP ROLE `+quoted)
	})
	limited, err := database.New(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database, config.ConnConfig.User, config.ConnConfig.Password = f.database, role, password
		return nil
	}})
	if err != nil {
		t.Fatal("open the probe pool", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = limited.Close(cleanup)
	})
	config := ssoAnonymizationConfig(t)
	config.Schema = "identity"
	worker, err := ssopg.NewSSOAnonymizationNotApplicable(limited, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Complete(f.ctx, scope); !errors.Is(err, sso.ErrConflict) || got.Acknowledgement.Valid() {
		t.Fatal("not_applicable treated an unusable sso_providers schema as absent", err)
	}
}
