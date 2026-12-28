//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// organizationDeletionSCIMActor is the fixture's one service account, the
// only one its SCIM kernel admission and query policies authorize.
const organizationDeletionSCIMActor identity.ActorID = directoryTestActor

// organizationDeletionSCIMPolicy authorizes only the organization deletion
// service actor: the SCIM owner's connection deletion on the organization and
// SSO's acknowledgement on the SCIM connection.
type organizationDeletionSCIMPolicy struct{}

func (organizationDeletionSCIMPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	outcome := authorization.Deny
	if r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == authorization.SubjectID(organizationDeletionSCIMActor) &&
		(r.Action == scimpostgres.OrganizationDeletionConnectionDeleteAction && r.Resource.Type == "organization" ||
			r.Action == ssopg.OrganizationDeletionSCIMAcknowledgeAction && r.Resource.Type == kernel.SCIMConnectionResource ||
			r.Action == ssopg.OrganizationDeletionDirectoryCloseAction && r.Resource.Type == kernel.SSODirectorySyncGenerationResource) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
}

type organizationDeletionSCIMJourney struct {
	x       managedDirectoryDeletionFixture
	key     identity.LifecycleAcknowledgementEvidenceKey
	cascade *scimpostgres.OrganizationDeletionConnectionCascade
	ack     *ssopg.OrganizationDeletionSCIMAcknowledgement
}

func newOrganizationDeletionSCIMJourney(t *testing.T) organizationDeletionSCIMJourney {
	t.Helper()
	x := newManagedDirectoryDeletionFixture(t)
	installDirectoryDeletionAcknowledgementSchema(t, x)
	f := x.provider.f
	if err := applyProviderMigration(t, f, ssopg.OrganizationDeletionSCIMAcknowledgementMigrationSource{Version: 701}); err != nil {
		t.Fatal("install the organization deletion SCIM acknowledgement storage", err)
	}
	if err := applyProviderMigration(t, f, organizationpg.DeletionCascadeMigrationSource{Version: 2100}); err != nil {
		t.Fatal("install the organization deletion cascades", err)
	}
	// Stand-ins for the remaining columns the pending deletion fence reads.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE TABLE IF NOT EXISTS organization.deletion_closures(tenant_id text NOT NULL,organization_id text NOT NULL);
 ALTER TABLE organization.organizations ADD COLUMN IF NOT EXISTS deletion_legal_hold boolean, ADD COLUMN IF NOT EXISTS deletion_legal_hold_version numeric`); err != nil {
		t.Fatal("install the organization deletion fence stand-ins", err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x2c, 0xd3})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := x.managed.WithOrganizationDeletionActor(organizationDeletionSCIMActor, organizationDeletionSCIMPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	config := x.provider.config
	ack, err := ssopg.NewOrganizationDeletionSCIMAcknowledgement(f.pool, cascade, ssopg.OrganizationDeletionSCIMAcknowledgementConfig{
		Authorization: organizationDeletionSCIMPolicy{}, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Coordinator: config.Coordinator,
		Acknowledgements: ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}},
	})
	if err != nil {
		t.Fatal("compose the organization deletion SCIM acknowledgement", err)
	}
	return organizationDeletionSCIMJourney{x: x, key: key, cascade: cascade, ack: ack}
}

// deleteOrganization archives the fixture's organization and admits its
// deletion, the state the organization owner leaves for its consumers.
func (j organizationDeletionSCIMJourney) deleteOrganization(t *testing.T) scimpostgres.OrganizationDeletion {
	t.Helper()
	return deleteOrganizationOn(t, j.x.provider.f, j.x.scope)
}

// deleteOrganizationOn archives the organization of scope and admits its
// deletion, installing the cascade table and the fence's stand-in columns
// when absent.
func deleteOrganizationOn(t *testing.T, f *orgFixture, s scim.Scope) scimpostgres.OrganizationDeletion {
	t.Helper()
	installDeletionFenceOn(t, f)
	return archiveAndAdmitDeletionOn(t, f, s)
}

// installDeletionFenceOn installs the cascade table and the fence's stand-in
// columns when absent, leaving every organization active.
func installDeletionFenceOn(t *testing.T, f *orgFixture) {
	t.Helper()
	var installed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.deletion_cascades') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !installed {
		if err := applyProviderMigration(t, f, organizationpg.DeletionCascadeMigrationSource{Version: 2100}); err != nil {
			t.Fatal("install the organization deletion cascades", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE TABLE IF NOT EXISTS organization.deletion_closures(tenant_id text NOT NULL,organization_id text NOT NULL);
 ALTER TABLE organization.organizations ADD COLUMN IF NOT EXISTS deletion_legal_hold boolean, ADD COLUMN IF NOT EXISTS deletion_legal_hold_version numeric`); err != nil {
		t.Fatal("install the organization deletion fence stand-ins", err)
	}
}

func archiveAndAdmitDeletionOn(t *testing.T, f *orgFixture, s scim.Scope) scimpostgres.OrganizationDeletion {
	t.Helper()
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived',deletion_legal_hold=false,deletion_legal_hold_version=2
 WHERE tenant_id=$1 AND organization_id=$2`, string(s.TenantID), string(s.OrganizationID)); err != nil {
		t.Fatal("archive the organization", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.deletion_cascades
 (tenant_id,organization_id,cascade_id,generation,plan_digest,organization_version,hold_version,status,command_id,admitted_at)
 SELECT $1::text,$2::text,$3::text,1,decode(repeat('ab',32),'hex'),o.version,1,5,$4,clock_timestamp() FROM organization.organizations o
 WHERE o.tenant_id=$1::text AND o.organization_id=$2::text`, string(s.TenantID), string(s.OrganizationID), string(cascade), string(command)); err != nil {
		t.Fatal("admit the organization deletion", err)
	}
	return scimpostgres.OrganizationDeletion{CascadeID: cascade, Generation: 1}
}

// proofCounts reports the stored retirement and absent-source proofs and the
// committed service-actor acknowledgement commands.
func (j organizationDeletionSCIMJourney) proofCounts(t *testing.T) (retired, absent, commands int) {
	t.Helper()
	f := j.x.provider.f
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM sso_providers.directory_sync_source_retirements),
 (SELECT count(*) FROM sso_providers.directory_sync_absent_source_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed')`, ssopg.OrganizationDeletionSCIMAcknowledgeAction).Scan(&retired, &absent, &commands); err != nil {
		t.Fatal(err)
	}
	return retired, absent, commands
}

func assertSCIMDeletionProof(t *testing.T, got ssopg.DirectorySyncSCIMDeletionAcknowledgement, scope scimpostgres.ConnectionDeletionBulkScope, key identity.LifecycleAcknowledgementEvidenceKey) []byte {
	t.Helper()
	r := got.Acknowledgement.Record()
	if got.CommandID == "" || !got.Acknowledgement.Valid() || r.CascadeID != identity.CascadeID(scope.CascadeID) || r.Generation != scope.Generation ||
		r.ConsumerID != "sso" || r.EventID != scope.TriggerEventID || r.Status != identity.LifecycleAcknowledgementApplied || r.EvidenceKeyVersion != 7 {
		t.Fatal("the proof is not the SSO retirement proof of this connection deletion")
	}
	wire, err := got.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := identity.ParseLifecycleAcknowledgementV1(wire, key); err != nil || parsed.Record() != r {
		t.Fatal("the proof does not verify under the producer key", err)
	}
	return wire
}

// A managed source's acknowledgement is refused while its organization is
// active or for another organization, both before any command; once the
// organization's deletion is admitted the service actor retires the source
// exactly as an administrator would, and a repeated call returns the stored
// proof without another command.
func TestOrganizationDeletionSCIMAcknowledgementRetiresManagedSource(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	scope := pendingDirectoryDeletion(t, j.x)
	early := scimpostgres.OrganizationDeletion{CascadeID: "AAAAAAAAAAAAAAAAAAAAAg", Generation: 1}
	if _, err := j.ack.Acknowledge(f.ctx, early, scope); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an active organization's connection was acknowledged", err)
	}
	deletion := j.deleteOrganization(t)
	foreign := scope
	foreign.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAABA"
	if _, err := j.ack.Acknowledge(f.ctx, deletion, foreign); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("another organization's connection was acknowledged under this deletion", err)
	}
	if retired, absent, commands := j.proofCounts(t); retired != 0 || absent != 0 || commands != 0 {
		t.Fatal("a refused acknowledgement stored evidence or a command", retired, absent, commands)
	}
	got, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil {
		t.Fatal("the service actor did not acknowledge the managed source", err)
	}
	wire := assertSCIMDeletionProof(t, got, scope, j.key)
	var stored []byte
	var receipt string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.acknowledgement,c.result::text FROM sso_providers.directory_sync_source_retirements r
 JOIN identity.commands c ON c.command_id=decode(translate(r.applied_command_id,'-_','+/')||'==','base64') AND c.purpose=$5 AND c.state='committed'
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4`,
		string(j.x.scope.TenantID), string(j.x.scope.OrganizationID), j.x.scope.ProviderID, j.x.scope.ConnectionID,
		ssopg.OrganizationDeletionSCIMAcknowledgeAction).Scan(&stored, &receipt); err != nil || !bytes.Equal(stored, wire) {
		t.Fatal("the retirement does not hold the returned proof under the service command", err)
	}
	again, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil || again.CommandID != got.CommandID {
		t.Fatal("the replay did not return the stored proof", err)
	}
	if replayed := assertSCIMDeletionProof(t, again, scope, j.key); !bytes.Equal(replayed, wire) {
		t.Fatal("the replayed proof differs")
	}
	if retired, absent, commands := j.proofCounts(t); retired != 1 || absent != 0 || commands != 1 {
		t.Fatal("the acknowledgement or its replay did not store exactly one retirement and command", retired, absent, commands)
	}
}

// An administrator's acknowledgement stored before the organization's
// deletion answers the service actor's acknowledgement as stored.
func TestOrganizationDeletionSCIMAcknowledgementReturnsTheAdministratorsProof(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	scope := pendingDirectoryDeletion(t, j.x)
	admin, err := j.x.sync.WithSCIMDeletionAcknowledgements(ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{
		CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: j.key}})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := admin.AcknowledgeSCIMDeletionDirectorySource(f.ctx, scope, directoryGenerationKey(t, "organization-deletion-scim-admin-first"))
	if err != nil {
		t.Fatal("the administrator did not acknowledge", err)
	}
	deletion := j.deleteOrganization(t)
	got, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil || got.CommandID != stored.CommandID {
		t.Fatal("the service actor did not return the administrator's stored proof", err)
	}
	want, err := stored.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if wire := assertSCIMDeletionProof(t, got, scope, j.key); !bytes.Equal(wire, want) {
		t.Fatal("the service actor's proof is not byte-identical to the administrator's")
	}
	if retired, absent, commands := j.proofCounts(t); retired != 1 || absent != 0 || commands != 0 {
		t.Fatal("adopting the stored proof ran a command or stored more evidence", retired, absent, commands)
	}
}

// Open directory sync work keeps the acknowledgement a retryable conflict
// that stores nothing.
func TestOrganizationDeletionSCIMAcknowledgementWaitsForOpenWork(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	scope := pendingDirectoryDeletion(t, j.x)
	deletion := j.deleteOrganization(t)
	if _, err := j.ack.Acknowledge(f.ctx, deletion, scope); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("open directory sync work did not keep the acknowledgement a conflict", err)
	}
	if retired, absent, _ := j.proofCounts(t); retired != 0 || absent != 0 {
		t.Fatal("open work stored a proof", retired, absent)
	}
	// The refusal reserves nothing: the deterministic command stays free.
	var reserved int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1`, ssopg.OrganizationDeletionSCIMAcknowledgeAction).Scan(&reserved); err != nil || reserved != 0 {
		t.Fatal("the open-work refusal reserved the acknowledgement command", reserved, err)
	}
	// Once the work settles, the same acknowledgement retires the source. The
	// archived organization has no administrator to cancel the generation;
	// the test settles it as its owner would.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceled',pending_batch=NULL,version=version+1
 WHERE generation_id=$1 AND state='running'`, string(open.ID)); err != nil {
		t.Fatal("settle the open generation", err)
	}
	got, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil {
		t.Fatal("the acknowledgement refused for open work did not succeed once the work settled", err)
	}
	assertSCIMDeletionProof(t, got, scope, j.key)
	if retired, absent, commands := j.proofCounts(t); retired != 1 || absent != 0 || commands != 1 {
		t.Fatal("the retried acknowledgement did not retire the source exactly once", retired, absent, commands)
	}
}

// bootstrapProvider is the provider scope of a bootstrap SCIM connection:
// it has no SSO provider and no managed binding.
const bootstrapProvider = "bootstrap-directory-provider"

// admitBootstrapDeletion seeds a bootstrap SCIM connection beside the
// managed source and has the service actor admit its deletion, returning its
// pending deletion scope.
func (j organizationDeletionSCIMJourney) admitBootstrapDeletion(t *testing.T, deletion scimpostgres.OrganizationDeletion) scimpostgres.ConnectionDeletionBulkScope {
	t.Helper()
	f, s := j.x.provider.f, j.x.scope
	const connection = "AAAAAAAAAAAAAAAAAAAAQQ"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,$3,$4,'AAAAAAAAAAAAAAAAAAAAQg',sha256('bootstrap-credential'::bytea),configuration_digest,
 1,'active',expires_at,authority_version,organization_credential_version,'AAAAAAAAAAAAAAAAAAAAUA',sha256('bootstrap-effect'::bytea)
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(s.TenantID), s.ConnectionID, bootstrapProvider, connection); err != nil {
		t.Fatal("seed a bootstrap SCIM connection", err)
	}
	target := scim.ConnectionScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: bootstrapProvider, ProviderConnectionID: connection}
	admitted, err := j.cascade.AdmitConnection(f.ctx, deletion, target, 1)
	if err != nil {
		t.Fatal("the service actor did not admit the bootstrap connection's deletion", err)
	}
	out := scimpostgres.ConnectionDeletionBulkScope{Connection: target, CascadeID: admitted.Deletion.Cascade.CascadeID, Generation: admitted.Deletion.Cascade.Generation}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT aggregate_version,trigger_event_id FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2`,
		string(out.CascadeID), out.Generation).Scan(&out.AggregateVersion, &out.TriggerEventID); err != nil {
		t.Fatal(err)
	}
	return out
}

// A bootstrap connection has no directory source: the service actor seals
// that absence, after which neither its provider nor a generation for its
// connection can ever be created.
func TestOrganizationDeletionSCIMAcknowledgementSealsAnAbsentSource(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	deletion := j.deleteOrganization(t)
	scope := j.admitBootstrapDeletion(t, deletion)
	got, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil {
		t.Fatal("the service actor did not seal the bootstrap connection's absent source", err)
	}
	wire := assertSCIMDeletionProof(t, got, scope, j.key)
	var stored []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT acknowledgement FROM sso_providers.directory_sync_absent_source_acknowledgements
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND applied_command_id=$5`,
		string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), bootstrapProvider, string(scope.Connection.ProviderConnectionID),
		string(got.CommandID)).Scan(&stored); err != nil || !bytes.Equal(stored, wire) {
		t.Fatal("the absent-source proof was not stored under the service command", err)
	}
	again, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil || again.CommandID != got.CommandID {
		t.Fatal("the replay did not return the stored absent-source proof", err)
	}
	if retired, absent, commands := j.proofCounts(t); retired != 0 || absent != 1 || commands != 1 {
		t.Fatal("the absent source was not sealed exactly once", retired, absent, commands)
	}
	assertSQLState := func(err error, constraint string) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != constraint {
			t.Fatal("the absent-source guard did not refuse", constraint, err)
		}
	}
	_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.providers
 SELECT (jsonb_populate_record(p,jsonb_build_object('provider_id',$3::text,'issuer_digest',sha256(p.issuer_digest)))).* FROM sso_providers.providers p
 WHERE p.tenant_id=$1 AND p.organization_id=$2 LIMIT 1`, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), bootstrapProvider)
	assertSQLState(err, "sso_directory_absent_source_guard")
	_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.directory_sync_generations
 SELECT (jsonb_populate_record(g,jsonb_build_object('provider_id',$2::text,'connection_id',$3::text,'generation_id','bootstrap-generation-0000000'))).*
 FROM sso_providers.directory_sync_generations g WHERE g.generation_id=$1`, string(open.ID), bootstrapProvider, string(scope.Connection.ProviderConnectionID))
	assertSQLState(err, "sso_directory_sync_absent_source_generation_guard")
}

// A provider insert and an absent-source acknowledgement for one provider key
// serialize: a provider committed first turns the acknowledgement into a
// retirement, and an absent-source proof committed first refuses the
// provider.
func TestOrganizationDeletionSCIMAcknowledgementSerializesWithProviderCreation(t *testing.T) {
	t.Run("provider first", func(t *testing.T) {
		j := newOrganizationDeletionSCIMJourney(t)
		f := j.x.provider.f
		deletion := j.deleteOrganization(t)
		scope := j.admitBootstrapDeletion(t, deletion)
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(f.ctx, `INSERT INTO sso_providers.providers
 SELECT (jsonb_populate_record(p,jsonb_build_object('provider_id',$3::text,'issuer_digest',sha256(p.issuer_digest)))).* FROM sso_providers.providers p
 WHERE p.tenant_id=$1 AND p.organization_id=$2 LIMIT 1`, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), bootstrapProvider); err != nil {
			t.Fatal("hold an uncommitted provider for the bootstrap key", err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := j.ack.Acknowledge(f.ctx, deletion, scope)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatal("the acknowledgement did not wait for the provider's advisory lock", err)
		case <-time.After(500 * time.Millisecond):
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal("the acknowledgement after the provider did not commit", err)
		}
		if retired, absent, _ := j.proofCounts(t); retired != 1 || absent != 0 {
			t.Fatal("a source whose provider committed first was not retired", retired, absent)
		}
	})
	t.Run("absent proof first", func(t *testing.T) {
		j := newOrganizationDeletionSCIMJourney(t)
		f := j.x.provider.f
		s := j.x.scope
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		// The acknowledgement's own statements: the advisory lock, then its
		// absent-source insert, uncommitted.
		if _, err := tx.Exec(f.ctx, `SELECT pg_catalog.pg_advisory_xact_lock(sso_providers.directory_source_lock_key($1,$2,$3))`,
			string(s.TenantID), string(s.OrganizationID), bootstrapProvider); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO sso_providers.directory_sync_absent_source_acknowledgements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 VALUES($1,$2,$3,'AAAAAAAAAAAAAAAAAAAAQQ','AAAAAAAAAAAAAAAAAAAAYA',1,'AAAAAAAAAAAAAAAAAAAAYQ','\x01',7,clock_timestamp())`,
			string(s.TenantID), string(s.OrganizationID), bootstrapProvider); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO sso_providers.providers
 SELECT (jsonb_populate_record(p,jsonb_build_object('provider_id',$3::text,'issuer_digest',sha256(p.issuer_digest)))).* FROM sso_providers.providers p
 WHERE p.tenant_id=$1 AND p.organization_id=$2 LIMIT 1`, string(s.TenantID), string(s.OrganizationID), bootstrapProvider)
			done <- err
		}()
		select {
		case err := <-done:
			t.Fatal("the provider insert did not wait for the acknowledgement's advisory lock", err)
		case <-time.After(500 * time.Millisecond):
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		err = <-done
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "sso_directory_absent_source_guard" {
			t.Fatal("a provider committed after the absent-source proof", err)
		}
		var providers int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM sso_providers.providers WHERE provider_id=$1`, bootstrapProvider).Scan(&providers); err != nil || providers != 0 {
			t.Fatal("the refused provider exists", providers, err)
		}
	})
}

// A proof another producer stores concurrently for the same connection
// deletion wins: the acknowledgement's own insert finds it once it commits
// and returns a retryable conflict, and the retry returns that stored proof
// without a command.
func TestOrganizationDeletionSCIMAcknowledgementYieldsToAConcurrentProof(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	scope := pendingDirectoryDeletion(t, j.x)
	deletion := j.deleteOrganization(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation,
		ConsumerID: "sso", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}, j.key)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	c := scope.Connection
	if _, err := tx.Exec(f.ctx, `INSERT INTO sso_providers.directory_sync_source_retirements
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,7,$9)`, string(c.TenantID), string(c.OrganizationID), string(c.ProviderID), string(c.ProviderConnectionID),
		string(scope.CascadeID), scope.Generation, string(other), wire, at); err != nil {
		t.Fatal("hold another producer's uncommitted proof", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := j.ack.Acknowledge(f.ctx, deletion, scope)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("the acknowledgement did not wait for the concurrent proof", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, sso.ErrConflict) {
		t.Fatal("the acknowledgement that lost to a concurrent proof was not a retryable conflict", err)
	}
	got, err := j.ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil || got.CommandID != other {
		t.Fatal("the retry did not return the concurrent producer's stored proof", err)
	}
	if replayed := assertSCIMDeletionProof(t, got, scope, j.key); !bytes.Equal(replayed, wire) {
		t.Fatal("the retry's proof differs from the stored one")
	}
	if retired, absent, commands := j.proofCounts(t); retired != 1 || absent != 0 || commands != 0 {
		t.Fatal("losing the race stored evidence or committed a command", retired, absent, commands)
	}
}
