//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type nativeOIDCLocalDispositionFixture struct {
	x          nativeCallbackJourneyFixture
	admin      *ssopg.ProviderService
	request    ssopg.ProviderOIDCLocalDispositionRequest
	credential providerDisableCredential
	sibling    identity.CommandID
	preserved  string
}

func newNativeOIDCLocalDispositionFixture(t *testing.T) nativeOIDCLocalDispositionFixture {
	t.Helper()
	return newNativeOIDCLocalDispositionFixtureWithTakeover(t, false)
}

func newNativeOIDCLocalDispositionFixtureWithTakeover(t *testing.T, takeover bool) nativeOIDCLocalDispositionFixture {
	t.Helper()
	return newNativeOIDCLocalDispositionFixtureFrom(t, takeover, ssopg.ProviderOIDCLocalDispositionMigrationSource{Version: 2000, ValidationVersion: 2001})
}

// newNativeOIDCLocalDispositionFixtureFrom installs the given local
// disposition variant after the provider-deletion history.
func newNativeOIDCLocalDispositionFixtureFrom(t *testing.T, takeover bool, disposition migrations.Source) nativeOIDCLocalDispositionFixture {
	t.Helper()
	x := newNativeCallbackJourneyFixture(t, "linked-member")
	f := x.start.enable.f
	var first ssopg.ProviderLoginCallbackResult
	var err error
	if takeover {
		first = completeNativeOIDCLocalDispositionTakeover(t, x)
	} else {
		first, err = x.completion.SigninCallback(f.ctx, x.request)
	}
	if err != nil || first.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create the real enabled-provider target deposit", err)
	}
	second, err := x.completion.SigninCallback(f.ctx, x.newAttempt(t, "local-disposition-sibling", nil, time.Now().UTC()))
	if err != nil || second.Completion.Outcome != identity.CommitOutcomeCommitted || x.posts.Load() != 2 {
		t.Fatal("create a separate genuine deposit that local disposition must preserve", err)
	}
	credential := nativeProviderDisableCredential(t, x.start)
	disabled, err := nativeProviderDisableService(t, x.start, providerDisablePolicy{}).ProviderDisable(f.ctx,
		nativeProviderDisableRequest(t, x.start, sso.ActiveTransactionDrain))
	if err != nil || disabled.Completion.Outcome != identity.CommitOutcomeCommitted || disabled.ActiveTransactionCount != 0 ||
		disabled.Completion.Feature == nil || disabled.Completion.Feature.BeforeVersion != 3 || disabled.Completion.Feature.AfterVersion != 4 {
		t.Fatal("commit the genuine v3-to-v4 drain with already completed callback custody", err)
	}
	installNativeProviderDeletionHistory(t, f, true)
	history, err := disposition.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(f.ctx)
			t.Fatal("install disposition phase", err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	admin := nativeProviderDeletionService(t, x.start.enable.base, false)
	provider := sso.ProviderID(x.started.ProviderID)
	deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: 4})
	if err != nil || deleted.Cascade.Status != organization.CascadeDeletionPending || deleted.Cascade.Generation != 1 {
		t.Fatal("admit the real v5 provider tombstone", err)
	}
	var rotationText, enableText string
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT r.command_id,e.command_id
 FROM sso_providers.credential_effects r JOIN sso_providers.command_effects e
 ON (e.tenant_id,e.organization_id,e.provider_id)=(r.tenant_id,r.organization_id,r.provider_id)
 JOIN sso_providers.enable_receipts a ON a.command_id=e.command_id
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.generation=1`,
		string(x.start.config.TenantID), string(x.start.enable.proof.OrganizationID), string(provider)).Scan(&rotationText, &enableText)
	if err != nil {
		t.Fatal("observe the actual native rotation and enable identities", err)
	}
	rotation, err := identity.ParseCommandID(rotationText)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := identity.ParseCommandID(enableText)
	if err != nil {
		t.Fatal(err)
	}
	fixture := nativeOIDCLocalDispositionFixture{x: x, admin: admin, credential: credential, sibling: second.Completion.Binding.CommandID,
		request: ssopg.ProviderOIDCLocalDispositionRequest{ProviderID: provider, CascadeID: deleted.Cascade.CascadeID, Generation: 1,
			Rotation: rotation, Enable: enabled, Disable: disabled.Completion.Binding.CommandID, Callback: first.Completion.Binding.CommandID}}
	fixture.preserved = fixture.snapshot(t)
	return fixture
}

func (x nativeOIDCLocalDispositionFixture) snapshot(t *testing.T) string {
	t.Helper()
	var out string
	err := x.x.start.enable.f.pool.Raw().QueryRow(x.x.start.enable.f.ctx, `SELECT jsonb_build_object(
 'provider',to_jsonb(p),'cascade',to_jsonb(c),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id),
 'provider-originals',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM sso_providers.command_effects e
  WHERE (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)),
 'credential-originals',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM sso_providers.credential_effects e
  WHERE (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)),
 'credentials',(SELECT jsonb_agg(to_jsonb(k) ORDER BY provider_id) FROM sso_providers.credentials k WHERE k.tenant_id=p.tenant_id),
 'other-grant',(SELECT to_jsonb(v) FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=p.tenant_id AND v.callback_command_id=$4),
 'selected-origin',(SELECT to_jsonb(v)-ARRAY['token_ciphertext','local_disposition','local_disposition_cascade_id',
  'local_disposition_generation','local_disposition_command_id','local_disposition_at','local_disposition_ciphertext_digest']::text[]
  FROM sso_providers.provider_login_token_sets v WHERE v.tenant_id=p.tenant_id AND v.callback_command_id=$5),
 'terminal',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))::text
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`, string(x.x.start.config.TenantID),
		string(x.x.start.enable.proof.OrganizationID), string(x.request.ProviderID), string(x.sibling), string(x.request.Callback)).Scan(&out)
	if err != nil {
		t.Fatal("observe protected native scope without disclosing custody", err)
	}
	return out
}

func (x nativeOIDCLocalDispositionFixture) service(t *testing.T) *ssopg.ProviderOIDCLocalDispositionService {
	t.Helper()
	s, err := ssopg.NewProviderOIDCLocalDispositionService(x.admin, x.x.start.service)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (x nativeOIDCLocalDispositionFixture) assertCommitted(t *testing.T, result identity.CommandResult) {
	t.Helper()
	if result.Outcome != identity.CommitOutcomeCommitted || result.Binding.CommandID == "" || result.Feature == nil ||
		result.Feature.Operation.OperationID != "identity.sso.provider-deletion.erase-oidc-token-local" ||
		result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 {
		t.Fatal("local disposition did not return its exact native command receipt")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var terminal bool
	err = x.x.start.enable.f.pool.Raw().QueryRow(x.x.start.enable.f.ctx, `SELECT local_disposition='erased-local'
 AND token_ciphertext IS NULL AND local_disposition_command_id=$3
 AND local_disposition_cascade_id=decode(translate($4,'-_','+/')||'==','base64')
 AND local_disposition_generation=1 AND local_disposition_at IS NOT NULL AND octet_length(local_disposition_ciphertext_digest)=32
 AND origin_operation='identity.sso.oidc-callback' AND provider_version=3 AND credential_generation=1 AND token_version=1
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
		string(x.x.start.config.TenantID), string(x.request.Callback), raw, string(x.request.CascadeID)).Scan(&terminal)
	if err != nil || !terminal || x.snapshot(t) != x.preserved || x.x.posts.Load() != 2 ||
		!reflect.DeepEqual(nativeProviderDisableCredential(t, x.x.start), x.credential) {
		t.Fatal("local disposition changed another grant, credential, pending owner or remote effect", err)
	}
}

func TestNativeOIDCLocalDispositionErasesOnlyExactVaultCiphertextAndReplaysOriginal(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixture(t)
	result, err := x.service(t).Erase(x.x.start.enable.f.ctx, x.request)
	if err != nil {
		t.Fatal("commit the selected native local disposition", err)
	}
	x.assertCommitted(t, result)
	for range 2 {
		repeated, err := x.service(t).Erase(x.x.start.enable.f.ctx, x.request)
		if err != nil || !reflect.DeepEqual(repeated, result) {
			t.Fatal("exact native retry changed its canonical local command", err)
		}
		x.assertCommitted(t, repeated)
	}
}

func TestNativeOIDCLocalDispositionRefusesForeignScopeAndUnprovedSuccessor(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixture(t)
	var retained []byte
	f := x.x.start.enable.f
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sha256(convert_to(to_jsonb(v)::text,'UTF8'))
 FROM sso_providers.provider_login_token_sets v WHERE tenant_id=$1 AND callback_command_id=$2`,
		string(x.x.start.config.TenantID), string(x.request.Callback)).Scan(&retained); err != nil {
		t.Fatal("observe original selected custody digest", err)
	}
	for _, change := range []func(*ssopg.ProviderOIDCLocalDispositionRequest){
		func(r *ssopg.ProviderOIDCLocalDispositionRequest) { r.Callback = x.sibling; r.Enable = commandID(t) },
		func(r *ssopg.ProviderOIDCLocalDispositionRequest) { r.CascadeID = organization.CascadeID(commandID(t)) },
		func(r *ssopg.ProviderOIDCLocalDispositionRequest) { r.Generation = 2 },
		func(r *ssopg.ProviderOIDCLocalDispositionRequest) { r.Failed = commandID(t) },
	} {
		request := x.request
		change(&request)
		out, err := x.service(t).Erase(x.x.start.enable.f.ctx, request)
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted || x.snapshot(t) != x.preserved || x.x.posts.Load() != 2 {
			t.Fatal("foreign or unproved predecessor changed custody")
		}
		var unchanged bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sha256(convert_to(to_jsonb(v)::text,'UTF8'))=$3
 FROM sso_providers.provider_login_token_sets v WHERE tenant_id=$1 AND callback_command_id=$2`,
			string(x.x.start.config.TenantID), string(x.request.Callback), retained).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("refusal changed the exact selected custody row", err)
		}
	}
}

func TestNativeOIDCLocalDispositionLostCommitRequiresCanonicalOriginal(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixture(t)
	f := x.x.start.enable.f
	pool, fault := providerLossPool(t, f, "UPDATE sso_providers.provider_login_token_sets")
	admin := nativeProviderDeletionService(t, nativeProviderDisableOnPool(t, x.x.start, pool, providerDisablePolicy{}), false)
	router, err := ssopg.NewProviderRouter(pool, ssopg.ProviderRouterConfig{Clock: x.x.start.enable.config.Clock, Envelope: x.x.start.enable.config.Envelope,
		MaximumDuration: 3 * time.Second, Lifetime: 8 * time.Second, PolicyVersion: 1, MaximumProviders: 4})
	if err != nil {
		t.Fatal(err)
	}
	login, err := ssopg.NewProviderLoginService(router, x.x.start.config)
	if err != nil {
		t.Fatal(err)
	}
	service, err := ssopg.NewProviderOIDCLocalDispositionService(admin, login)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := service.Erase(f.ctx, x.request)
	var unknown identity.UnknownCommitError
	if !fault.seen.Load() || !fault.lost.Load() || !errors.As(err, &unknown) || lost.Outcome != identity.CommitOutcomeUnknown ||
		unknown.CommandID == "" || lost.Binding.CommandID != unknown.CommandID {
		t.Fatal("lost native COMMIT reply fabricated local success or a successor", err)
	}
	recovered, err := x.service(t).Erase(f.ctx, x.request)
	if err != nil || recovered.Binding != lost.Binding {
		t.Fatal("fresh native owner did not recover its canonical original", err)
	}
	x.assertCommitted(t, recovered)
}

// Local disposition installed without its cascade key is refused at
// readiness and inside the Work; the cascade step makes it ready.
func TestNativeOIDCLocalDispositionRequiresCascadeKey(t *testing.T) {
	x := newNativeOIDCLocalDispositionFixtureFrom(t, false, ssopg.ProviderOIDCLocalDispositionStandaloneMigrationSource{Version: 2000, ValidationVersion: 2001})
	f := x.x.start.enable.f
	service := x.service(t)
	if err := service.CheckReadiness(f.ctx); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("readiness accepted a tombstone without its cascade key", err)
	}
	refused, err := service.Erase(f.ctx, x.request)
	if err == nil || refused.Outcome == identity.CommitOutcomeCommitted || refused.Binding.CommandID == "" {
		t.Fatal("the Work recorded a deletion disposition without the cascade key", err)
	}
	var retained bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT local_disposition='retained' AND token_ciphertext IS NOT NULL
 FROM sso_providers.provider_login_token_sets WHERE tenant_id=$1 AND callback_command_id=$2`,
		string(x.x.start.config.TenantID), string(x.request.Callback)).Scan(&retained); err != nil || !retained || x.snapshot(t) != x.preserved {
		t.Fatal("a refused disposition changed custody", err)
	}
	if err := applyProviderMigration(t, f, ssopg.ProviderOIDCLocalDispositionCascadeMigrationSource{Version: 2200, ValidationVersion: 2201}); err != nil {
		t.Fatal("install the cascade key", err)
	}
	if err := service.CheckReadiness(f.ctx); err != nil {
		t.Fatal("readiness refused the validated cascade key", err)
	}
	// The refused command is terminal; its named successor commits.
	if again, err := service.Erase(f.ctx, x.request); err == nil || again.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an exact retry of the refused command committed", err)
	}
	x.request.Failed = refused.Binding.CommandID
	result, err := service.Erase(f.ctx, x.request)
	if err != nil {
		t.Fatal("the successor did not commit once the cascade key was validated", err)
	}
	x.assertCommitted(t, result)
}
