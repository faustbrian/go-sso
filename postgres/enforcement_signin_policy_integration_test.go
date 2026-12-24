//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const enforcementRecoveryFactor = "AAAAAAAAAAAAAAAAAAAAAQ"

type enforcementSigninWork struct {
	kernel.Work
	intent      passwordpg.PasswordSigninPolicyIntent
	queries     []tracedQuery
	replacement string
}

func (w *enforcementSigninWork) Intent() passwordpg.PasswordSigninPolicyIntent { return w.intent }
func (w *enforcementSigninWork) Query(ctx context.Context, sql string, args ...any) (*kernel.WorkRows, error) {
	w.queries = append(w.queries, tracedQuery{sql: sql, args: append([]any(nil), args...)})
	if w.replacement != "" && strings.Contains(sql, "sso_providers.enforcement_policies") {
		return w.Work.Query(ctx, w.replacement)
	}
	return w.Work.Query(ctx, sql, args...)
}

// Borrow a genuine native organization command's primary Work, then abort before
// Apply. This only tests the storage decision; native authentication/issuance is
// proved by the password and Reference consumer journeys, not by this helper.
func enforcementPolicyWork(t *testing.T, f *orgFixture, intent passwordpg.PasswordSigninPolicyIntent) (*enforcementSigninWork, func()) {
	t.Helper()
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	core, err := organization.NewService(f.sessions, repository, fixturePolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := core.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: "policy-work", Slug: "policy-work", Name: "Policy Work", CorrelationID: "enforcement-policy-test"})
	if err != nil {
		t.Fatal("prepare native read Work", err)
	}
	command, err := f.participant.MapCommand(prepared)
	if err != nil {
		t.Fatal(err)
	}
	command, counters, err := f.configuration.Risk.PrepareCommandCounters(command, risk.Subject{Actor: "owner", Resource: "policy-work", Network: "127.0.0.1"}, time.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	b := spec.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: "identity.organization.create", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, spec.Operation, "organization", record)
	if err != nil {
		t.Fatal(err)
	}
	c := f.configuration.Coordinator
	plan, err := c.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: f.configuration.Registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: f.participant.Descriptor(), Operation: spec.Operation}, SubjectType: "organization", Lifecycle: &kernel.LifecyclePlan{EventType: "organization.created.v1", BeforeVersion: 0, AfterVersion: 1}, CommandCounters: &counters, Audits: []kernel.AuditPlan{{EventType: "identity.organization.create", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal(err)
	}
	reservation, result, err := c.ReserveCommand(f.ctx, b, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("reserve exact native Work", err, result.Outcome)
	}
	w, err := c.Begin(f.ctx, reservation)
	if err != nil {
		t.Fatal("begin exact native Work", err)
	}
	stop := func() { _, _ = c.Abort(w, identity.UnavailableError{}) }
	t.Cleanup(stop)
	return &enforcementSigninWork{Work: w, intent: intent}, stop
}

func enforcementPolicyFixture(t *testing.T) *orgFixture {
	t.Helper()
	return newOrgFixture(t, ssopg.ProviderMigrationSource{Version: 320}, ssopg.ProviderEnforcementMigrationSource{Version: 327}, ssopg.RequiredEnforcementMigrationSource{Version: 328})
}

func seedEnforcementMembership(t *testing.T, f *orgFixture, id, user, role string) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES('org-test-basic',$1::text,$1::text,'Policy fixture','active',1,1,1)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES('org-test-basic',$1,$2,$3,'active',1,1)`, id, user, role); err != nil {
		t.Fatal(err)
	}
}

func seedRequiredEnforcement(t *testing.T, f *orgFixture, id, user string) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode,recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version) VALUES('org-test-basic',$1,37,'required',$2,$3,7,11)`, id, user, enforcementRecoveryFactor); err != nil {
		t.Fatal(err)
	}
}

func TestEnforcementSigninPolicyActualWorkRecoveryAlternatives(t *testing.T) {
	f := enforcementPolicyFixture(t)
	seedEnforcementMembership(t, f, "required", "owner", "owner")
	seedRequiredEnforcement(t, f, "required", "owner")
	for _, tc := range []struct {
		name                  string
		stage                 passwordpg.PasswordSigninPolicyStage
		factor                string
		enrollment, authority uint64
		allow                 bool
	}{
		{"single-factor", passwordpg.PasswordSigninPolicySingleFactor, "", 0, 0, false},
		{"pending-recovery", passwordpg.PasswordSigninPolicyChallenge, "", 0, 0, true},
		{"exact-totp", passwordpg.PasswordSigninPolicyTOTP, enforcementRecoveryFactor, 7, 11, true},
		{"other-mfa", passwordpg.PasswordSigninPolicyOtherMFA, "", 0, 0, false},
		{"wrong-factor", passwordpg.PasswordSigninPolicyTOTP, "AAAAAAAAAAAAAAAAAAAAAg", 7, 11, false},
		{"stale-enrollment", passwordpg.PasswordSigninPolicyTOTP, enforcementRecoveryFactor, 6, 11, false},
		{"stale-factor-authority", passwordpg.PasswordSigninPolicyTOTP, enforcementRecoveryFactor, 7, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: tc.stage, TOTPFactorID: tc.factor, EnrollmentVersion: tc.enrollment, FactorAuthorityVersion: tc.authority})
			defer stop()
			err := (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner")
			if (err == nil) != tc.allow || !tc.allow && !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("required recovery alternative differs", err)
			}
			if len(w.queries) != 2 || len(w.queries[1].args) != 2 || w.queries[1].args[0] != "org-test-basic" || w.queries[1].args[1] != `["required"]` {
				t.Fatal("policy did not use exact complete same-Work set", len(w.queries))
			}
		})
	}
	w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicyChallenge})
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET role='administrator' WHERE organization_id='required'`); err != nil {
		t.Fatal(err)
	}
	if err := (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("current administrator recovery denied", err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET role='member' WHERE organization_id='required'`); err != nil {
		t.Fatal(err)
	}
	if err := (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("uncommitted role withdrawal not visible on same Work", err)
	}
	stop()
}

func TestEnforcementSigninPolicyEveryActiveOrganizationAndElectiveAbsence(t *testing.T) {
	f := enforcementPolicyFixture(t)
	seedEnforcementMembership(t, f, "a", "owner", "owner")
	seedEnforcementMembership(t, f, "b", "owner", "administrator")
	seedEnforcementMembership(t, f, "foreign-user", "member", "owner")
	seedRequiredEnforcement(t, f, "foreign-user", "member")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode,recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version) VALUES('org-test-other','a',1,'required','owner',$1,7,11)`, enforcementRecoveryFactor); err != nil {
		t.Fatal(err)
	}
	policy := ssopg.EnforcementSigninPolicy{}
	w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor})
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("elective absent policy denied", err)
	}
	if _, err := w.Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES('org-test-basic','a',73,'disabled')`); err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("explicit disabled policy denied", err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='owner',recovery_totp_id=$1,recovery_totp_version=7,recovery_factor_authority_version=11 WHERE organization_id='a'`, enforcementRecoveryFactor); err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("same-Work uncommitted required policy was bypassed", err)
	}
	w.intent = passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicyChallenge}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("exact recovery user denied beside absent policy", err)
	}
	if _, err := w.Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode,recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version) VALUES('org-test-basic','b',1,'required','member',$1,7,11)`, enforcementRecoveryFactor); err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("one admitting organization bypassed another required owner", err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET recovery_user_id='owner' WHERE organization_id='b'`); err != nil {
		t.Fatal(err)
	}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("all required organizations did not admit exact recovery user", err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET state='removed' WHERE organization_id IN('a','b')`); err != nil {
		t.Fatal(err)
	}
	w.intent = passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("removed memberships retained password policy", err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET state='active' WHERE organization_id IN('a','b')`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE organization.organizations SET state='archived' WHERE organization_id IN('a','b')`); err != nil {
		t.Fatal(err)
	}
	w.intent = passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor}
	if err := policy.CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); err != nil {
		t.Fatal("inactive organizations retained password policy", err)
	}
	stop()
}

func TestEnforcementSigninPolicyUninstalledRequiredSchemaFailsClosed(t *testing.T) {
	f := newOrgFixture(t, ssopg.ProviderMigrationSource{Version: 320}, ssopg.ProviderEnforcementMigrationSource{Version: 327})
	seedEnforcementMembership(t, f, "required", "owner", "owner")
	w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor})
	defer stop()
	if err := (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("uninstalled selected policy schema was treated as elective absence", err)
	}
}

func TestEnforcementSigninPolicyMalformedAuthorityFailsClosed(t *testing.T) {
	f := enforcementPolicyFixture(t)
	seedEnforcementMembership(t, f, "required", "owner", "owner")
	seedRequiredEnforcement(t, f, "required", "owner")
	w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicyChallenge})
	defer stop()
	for _, replacement := range []string{
		`SELECT 'required','org-test-basic','37','unknown',NULL::text,NULL::text,NULL::text,NULL::text`,
		`SELECT 'required','org-test-other','37','disabled',NULL::text,NULL::text,NULL::text,NULL::text`,
		`SELECT 'required','org-test-basic','18446744073709551616','disabled',NULL::text,NULL::text,NULL::text,NULL::text`,
		`SELECT 'required','org-test-basic','37','required','owner',NULL::text,'7','11'`,
		`SELECT 'required','org-test-basic','37','disabled','owner',NULL::text,NULL::text,NULL::text`,
		`SELECT 'required','org-test-basic','37','required','owner','bad-factor','7','11'`,
		`SELECT 'wrong-organization','org-test-basic','37','disabled',NULL::text,NULL::text,NULL::text,NULL::text`,
		`SELECT 'required','org-test-basic','37','disabled',NULL::text,NULL::text,NULL::text,NULL::text WHERE false`,
	} {
		w.replacement = replacement
		if err := (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", "owner"); !errors.Is(err, sso.ErrUnavailable) {
			t.Fatal("malformed or incomplete authority was admitted", err)
		}
	}
}

func TestRequiredEnforcementMigrationPreservesDisabledHistoryAndRejectsPartialRecovery(t *testing.T) {
	f := newOrgFixture(t, ssopg.ProviderMigrationSource{Version: 320}, ssopg.ProviderEnforcementMigrationSource{Version: 327})
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies VALUES('org-test-basic','existing',73,'disabled')`); err != nil {
		t.Fatal(err)
	}
	installSAMLIDPStorage(t, f, ssopg.RequiredEnforcementMigrationSource{Version: 328})
	var version, mode string
	var recovery *string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,mode,recovery_user_id FROM sso_providers.enforcement_policies WHERE organization_id='existing'`).Scan(&version, &mode, &recovery); err != nil || version != "73" || mode != "disabled" || recovery != nil {
		t.Fatal("migration changed persisted disabled baseline", err)
	}
	for _, sql := range []string{
		`UPDATE sso_providers.enforcement_policies SET mode='required'`,
		`UPDATE sso_providers.enforcement_policies SET recovery_user_id='owner'`,
		`UPDATE sso_providers.enforcement_policies SET mode='unknown'`,
		`UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='owner',recovery_totp_id='AAAAAAAAAAAAAAAAAAAAAQ',recovery_totp_version=0,recovery_factor_authority_version=1`,
		`UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='owner',recovery_totp_id='AAAAAAAAAAAAAAAAAAAAAQ',recovery_totp_version=1,recovery_factor_authority_version=18446744073709551616`,
		`UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='bad user',recovery_totp_id='AAAAAAAAAAAAAAAAAAAAAQ',recovery_totp_version=1,recovery_factor_authority_version=1`,
		`UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='owner',recovery_totp_id='AAAAAAAAAAAAAAAAAAAAAB',recovery_totp_version=1,recovery_factor_authority_version=1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err == nil {
			t.Fatal("schema admitted malformed required or partial disabled recovery")
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.enforcement_policies SET mode='required',recovery_user_id='owner',recovery_totp_id=$1,recovery_totp_version=18446744073709551615,recovery_factor_authority_version=18446744073709551615`, enforcementRecoveryFactor); err != nil {
		t.Fatal("schema rejected positive uint64 boundary", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode) VALUES('org-test-basic','original-bootstrap',1,'disabled') ON CONFLICT(tenant_id,organization_id) DO NOTHING`); err != nil {
		t.Fatal("original disabled bootstrap no longer works", err)
	}
	var source migrations.Source = ssopg.RequiredEnforcementMigrationSource{Version: 328}
	if _, err := source.Load(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// Synthetic facts model selectivity and storage volume only. Each decision and
// its captured query still run on genuine tenant-fenced native Work. Measurements
// cover the new gate, not credential comparison, full signin or customer load.
func TestEnforcementSigninPolicyActualWorkQueryScale(t *testing.T) {
	f := enforcementPolicyFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
SELECT 'org-test-basic','scale-'||lpad(n::text,6,'0'),'scale-'||n,'Scale fixture','active',1,1,1 FROM generate_series(1,20000) n;
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'outsider','member','active',1,1 FROM organization.organizations;
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'owner','owner','active',1,1 FROM organization.organizations WHERE organization_id<='scale-000064';
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'second','owner','active',1,1 FROM organization.organizations WHERE organization_id<='scale-000065';
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
VALUES('org-test-basic','scale-019999','member','owner','active',1,1);
INSERT INTO sso_providers.enforcement_policies(tenant_id,organization_id,version,mode)
SELECT CASE WHEN n<=10000 THEN 'org-test-basic' ELSE 'cold-'||(n%1000)::text END,'scale-'||lpad(n::text,6,'0'),1,'disabled' FROM generate_series(1,20000) n;
ANALYZE organization.organizations; ANALYZE organization.memberships; ANALYZE sso_providers.enforcement_policies`); err != nil {
		t.Fatal("seed representative storage distributions", err)
	}
	var engine string
	var policies, hot, memberships int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id='org-test-basic'),(SELECT count(*) FROM organization.memberships) FROM sso_providers.enforcement_policies`).Scan(&engine, &policies, &hot, &memberships); err != nil || policies != 20000 || hot != 10000 || memberships != 20130 {
		t.Fatal("representative cardinality differs", policies, hot, memberships, err)
	}
	var columns, indexes []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT jsonb_agg(jsonb_build_object('column',attname,'type',format_type(atttypid,atttypmod)) ORDER BY attnum) FROM pg_attribute WHERE attrelid='sso_providers.enforcement_policies'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('definition',pg_get_indexdef(indexrelid),'valid',indisvalid,'ready',indisready)) FROM pg_index WHERE indrelid='sso_providers.enforcement_policies'::regclass)`).Scan(&columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated PostgreSQL=%s policies=%d dense tenant=%d sparse tenants=1000 memberships=%d; actual columns=%s indexes=%s; warmed pool, no concurrent load or forced planner settings", engine, policies, hot, memberships, columns, indexes)
	for _, tc := range []struct {
		name, user string
		want       int
		overflow   bool
	}{
		{"no-memberships", "absent", 0, false},
		{"sparse-missing-exact-policy", "member", 1, false},
		{"dense-64-policy-boundary", "owner", 64, false},
		{"overflow-65-denies-no-prefix", "second", 65, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, stop := enforcementPolicyWork(t, f, passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor})
			defer stop()
			var durations [2][]time.Duration
			var captured tracedQuery
			for sample := range 8 {
				for step := range 2 {
					mode := (sample + step) % 2
					w.queries = nil
					started := time.Now()
					var err error
					if mode == 0 {
						var got []organization.Member
						got, err = organizationpg.ReadActiveUserMemberships(f.ctx, w, "org-test-basic", identity.UserID(tc.user))
						if !tc.overflow && len(got) != tc.want {
							t.Fatal("baseline membership count differs", len(got))
						}
					} else {
						err = (ssopg.EnforcementSigninPolicy{}).CheckPasswordSignin(f.ctx, w, "org-test-basic", identity.UserID(tc.user))
					}
					if sample > 0 {
						durations[mode] = append(durations[mode], time.Since(started))
					}
					if (err != nil) != tc.overflow {
						t.Fatal("bounded actual Work decision differs", err)
					}
					wantQueries := 1
					if mode == 1 && tc.want > 0 && !tc.overflow {
						wantQueries = 2
						captured = w.queries[len(w.queries)-1]
					}
					if len(w.queries) != wantQueries {
						t.Fatal("gate added per-organization query amplification", len(w.queries))
					}
				}
			}
			for mode, name := range []string{"membership-only", "selected-policy"} {
				sort.Slice(durations[mode], func(i, j int) bool { return durations[mode][i] < durations[mode][j] })
				t.Logf("%s %s seven alternating warmed actual Work calls median=%s max=%s", tc.name, name, durations[mode][3], durations[mode][6])
			}
			stop()
			if captured.sql == "" {
				return
			}
			if len(captured.args) != 2 {
				t.Fatal("unexpected native query arguments")
			}
			tenant, tenantOK := captured.args[0].(string)
			ids, idsOK := captured.args[1].(string)
			var decoded []string
			if !tenantOK || !idsOK || tenant != "org-test-basic" || json.Unmarshal([]byte(ids), &decoded) != nil || len(decoded) != tc.want {
				t.Fatal("actual query scalar binding shape differs")
			}
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			// Work's fixed primitive codec uses binary PostgreSQL text OID 25 for
			// each Go string, including the explicitly cast bounded JSON scalar.
			for range 3 {
				result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+captured.sql, [][]byte{[]byte(tenant), []byte(ids)}, []uint32{25, 25}, []int16{1, 1}, nil).Read()
				if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("measure exact Work text-bound policy query", result.Err)
				}
				var plans []struct {
					Plan          nativeOAuth2CallbackPlan `json:"Plan"`
					ExecutionTime float64                  `json:"Execution Time"`
				}
				if err := json.Unmarshal(result.Rows[0][0], &plans); err != nil || len(plans) != 1 || plans[0].Plan.ActualRows != float64(tc.want) {
					t.Fatal("exact policy plan rows differ", err)
				}
				indexed := false
				var inspect func(nativeOAuth2CallbackPlan)
				inspect = func(node nativeOAuth2CallbackPlan) {
					if node.RelationName == "enforcement_policies" {
						if node.NodeType == "Seq Scan" || node.ActualRows > 1 || node.ActualLoops > tc.want || node.FilteredRows != 0 {
							t.Fatal("bounded gate scanned growing policy history", node)
						}
						indexed = indexed || node.IndexName == "enforcement_policies_pkey"
					}
					for _, child := range node.ChildPlans {
						inspect(child)
					}
				}
				inspect(plans[0].Plan)
				if !indexed || plans[0].Plan.SharedHit+plans[0].Plan.SharedRead > 1024 {
					t.Fatal("policy gate lacks bounded composite-key access", plans[0].Plan)
				}
				t.Logf("SQL=%s Go-bindings=[string string] native-OIDs=[25 25] binary-format=[1 1] execution-ms=%.3f structural-plan=%+v", captured.sql, plans[0].ExecutionTime, plans[0].Plan)
			}
		})
	}
}
