//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (j organizationDeletionSCIMJourney) directoryClose(t *testing.T) *ssopg.OrganizationDeletionDirectoryClose {
	t.Helper()
	config := j.x.provider.config
	closer, err := ssopg.NewOrganizationDeletionDirectoryClose(j.x.provider.f.pool, ssopg.OrganizationDeletionDirectoryCloseConfig{
		ActorID: organizationDeletionSCIMActor, Authorization: organizationDeletionSCIMPolicy{}, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Coordinator: config.Coordinator,
	})
	if err != nil {
		t.Fatal("compose the organization deletion directory close", err)
	}
	return closer
}

func (j organizationDeletionSCIMJourney) closeRequest(deletion scimpostgres.OrganizationDeletion, id identity.CommandID) ssopg.OrganizationDeletionDirectoryCloseRequest {
	return ssopg.OrganizationDeletionDirectoryCloseRequest{TenantID: j.x.scope.TenantID, OrganizationID: j.x.scope.OrganizationID,
		CascadeID: deletion.CascadeID, Generation: deletion.Generation, GenerationID: id}
}

func (j organizationDeletionSCIMJourney) closeCommands(t *testing.T) int {
	t.Helper()
	var n int
	if err := j.x.provider.f.pool.Raw().QueryRow(j.x.provider.f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed'`,
		ssopg.OrganizationDeletionDirectoryCloseAction).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An archived organization's running generation is closed by the
// organization deletion service actor in one transition; the closed
// generation is then reported without another command, and the SCIM
// deletion proof producer no longer waits on it.
func TestOrganizationDeletionDirectoryCloseClosesARunningGeneration(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	scope := pendingDirectoryDeletion(t, j.x)
	closer := j.directoryClose(t)
	early := scimpostgres.OrganizationDeletion{CascadeID: "AAAAAAAAAAAAAAAAAAAAAg", Generation: 1}
	if _, err := closer.Close(f.ctx, j.closeRequest(early, open.ID)); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("an active organization's generation was closed", err)
	}
	deletion := j.deleteOrganization(t)
	foreign := j.closeRequest(deletion, open.ID)
	foreign.OrganizationID = "AAAAAAAAAAAAAAAAAAAABA"
	if _, err := closer.Close(f.ctx, foreign); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("another organization's request closed the generation", err)
	}
	if n := j.closeCommands(t); n != 0 {
		t.Fatal("a refused close committed a command", n)
	}
	got, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || !got.Closed || got.State != ssopg.DirectorySyncCanceled || got.Version != open.Version+1 {
		t.Fatal("the running generation was not closed in one transition", got, err)
	}
	again, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || again != got || j.closeCommands(t) != 1 {
		t.Fatal("a closed generation was not reported without another command", again, err)
	}
	// A closed generation is reported only under the pending deletion.
	if _, err := closer.Close(f.ctx, j.closeRequest(early, open.ID)); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("a closed generation was reported without its pending deletion", err)
	}
	if _, err := j.ack.Acknowledge(f.ctx, deletion, scope); err != nil {
		t.Fatal("the SCIM deletion proof still waited after the close", err)
	}
}

// A reconciling generation holding a batch closes in two transitions, each
// its own command: to canceling, then to canceled with the batch dropped. A
// stale caller is a typed conflict.
func TestOrganizationDeletionDirectoryCloseDropsAHeldBatchInTwoTransitions(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	// Stand in for a batch held when the organization was archived.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='reconciling',pending_batch=sha256('held-batch'::bytea),version=version+1
 WHERE generation_id=$1 AND state='running'`, string(open.ID)); err != nil {
		t.Fatal("hold a batch on the open generation", err)
	}
	deletion := j.deleteOrganization(t)
	closer := j.directoryClose(t)
	first, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || first.Closed || first.State != ssopg.DirectorySyncCanceling || first.Version != open.Version+2 {
		t.Fatal("the reconciling generation did not move to canceling first", first, err)
	}
	second, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || !second.Closed || second.State != ssopg.DirectorySyncCanceled || second.Version != open.Version+3 {
		t.Fatal("the canceling generation was not closed", second, err)
	}
	var batch bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pending_batch IS NOT NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(open.ID)).Scan(&batch); err != nil || batch {
		t.Fatal("the held batch was not dropped", batch, err)
	}
	if n := j.closeCommands(t); n != 2 {
		t.Fatal("the two transitions did not commit two commands", n)
	}
}

// denyOnceInWork allows every decision except the one numbered deny, which
// lands inside the command's Work after the pre-command checks passed: the
// forced in-Work refusal of a race.
type denyOnceInWork struct {
	calls *atomic.Int32
	deny  int32
}

func (p denyOnceInWork) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if p.calls.Add(1) == p.deny {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return organizationDeletionSCIMPolicy{}.Decide(ctx, c)
}

// An acknowledgement refused inside its Work keeps that refusal under its
// own command; the next call runs a new deterministic attempt and retires
// the source, so a race never blocks the acknowledgement for good.
func TestOrganizationDeletionSCIMAcknowledgementRetriesAfterAnInWorkRefusal(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	scope := pendingDirectoryDeletion(t, j.x)
	deletion := j.deleteOrganization(t)
	var calls atomic.Int32
	config := j.x.provider.config
	ack, err := ssopg.NewOrganizationDeletionSCIMAcknowledgement(f.pool, j.cascade, ssopg.OrganizationDeletionSCIMAcknowledgementConfig{
		Authorization: denyOnceInWork{calls: &calls, deny: 3}, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Coordinator: config.Coordinator,
		Acknowledgements: ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: j.key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ack.Acknowledge(f.ctx, deletion, scope); err == nil {
		t.Fatal("the in-Work refusal did not refuse")
	}
	var refused int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state<>'committed'`,
		ssopg.OrganizationDeletionSCIMAcknowledgeAction).Scan(&refused); err != nil || refused != 1 {
		t.Fatal("the in-Work refusal did not leave its own refused attempt", refused, err)
	}
	got, err := ack.Acknowledge(f.ctx, deletion, scope)
	if err != nil {
		t.Fatal("the acknowledgement after an in-Work refusal did not succeed", err)
	}
	assertSCIMDeletionProof(t, got, scope, j.key)
	if retired, _, commands := j.proofCounts(t); retired != 1 || commands != 1 {
		t.Fatal("the retry did not retire the source once", retired, commands)
	}
}

// The same holds for the generation close: a close refused inside its Work
// does not block the next call.
func TestOrganizationDeletionDirectoryCloseRetriesAfterAnInWorkRefusal(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	deletion := j.deleteOrganization(t)
	var calls atomic.Int32
	config := j.x.provider.config
	closer, err := ssopg.NewOrganizationDeletionDirectoryClose(f.pool, ssopg.OrganizationDeletionDirectoryCloseConfig{
		// Decision 1 is the pre-command authorization and 2 the attempt's
		// admission observation; 3 is the Work's own fence.
		ActorID: organizationDeletionSCIMActor, Authorization: denyOnceInWork{calls: &calls, deny: 3}, Clock: clock.System{}, MaximumDuration: 5 * time.Second,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Coordinator: config.Coordinator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID)); err == nil {
		t.Fatal("the in-Work refusal did not refuse")
	}
	var refused int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state<>'committed'`,
		ssopg.OrganizationDeletionDirectoryCloseAction).Scan(&refused); err != nil || refused != 1 {
		t.Fatal("the in-Work refusal did not leave its own refused attempt", refused, err)
	}
	got, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || !got.Closed || got.State != ssopg.DirectorySyncCanceled {
		t.Fatal("the close after an in-Work refusal did not close the generation", got, err)
	}
	if n := j.closeCommands(t); n != 1 {
		t.Fatal("the retried close did not commit once", n)
	}
}

// Concurrent closes of the same generation commit one transition: the
// generation's state and version are compared inside the Work, so the loser
// is a refused attempt or a conflict, and the generation advances once.
func TestOrganizationDeletionDirectoryCloseCommitsOneOfConcurrentCloses(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	deletion := j.deleteOrganization(t)
	closer := j.directoryClose(t)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil && !errors.Is(err, sso.ErrConflict) {
			t.Fatal("a concurrent close failed other than as a conflict", err)
		}
	}
	got, err := closer.Close(f.ctx, j.closeRequest(deletion, open.ID))
	if err != nil || !got.Closed || got.State != ssopg.DirectorySyncCanceled || got.Version != open.Version+1 {
		t.Fatal("concurrent closes did not advance the generation exactly once", got, err)
	}
	if n := j.closeCommands(t); n != 1 {
		t.Fatal("concurrent closes committed more than one transition", n)
	}
}

// A closed generation of an organization whose deletion is not pending is
// refused, not reported.
func TestOrganizationDeletionDirectoryCloseRefusesAClosedGenerationOfAnActiveOrganization(t *testing.T) {
	j := newOrganizationDeletionSCIMJourney(t)
	f := j.x.provider.f
	open := j.x.start(t)
	installDeletionFenceOn(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.directory_sync_generations SET state='canceled',version=version+1 WHERE generation_id=$1 AND state='running'`, string(open.ID)); err != nil {
		t.Fatal("cancel the generation", err)
	}
	active := scimpostgres.OrganizationDeletion{CascadeID: "AAAAAAAAAAAAAAAAAAAAAg", Generation: 1}
	if got, err := j.directoryClose(t).Close(f.ctx, j.closeRequest(active, open.ID)); !errors.Is(err, sso.ErrForbidden) || got.Closed {
		t.Fatal("an active organization's closed generation was reported", got, err)
	}
}
