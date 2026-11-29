//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type providerDeletionSessionNonIssuanceObserver interface {
	ObserveProviderDeletionSessionNonIssuance(context.Context, sso.ProviderID, organization.CascadeID, uint64, ssopg.ProviderDeletionSessionNonIssuanceQuery) (bool, error)
}

func TestProviderDeletionSessionCandidatesSP(t *testing.T) {
	x := newNativeSAMLCallbackFixture(t)
	f, profile := x.start.start.enable.f, x.start.profiles[0]
	ctx := f.ctx
	tenant := x.start.start.config.TenantID
	issued, err := x.completion.SigninCallback(ctx, x.request)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit the genuine original SP SAML session", err)
	}
	sibling := newNativeSAMLProviderSibling(t, x, nil)
	pending := startProviderDeletionInventorySAML(t, x, "inventory-pending")
	retired := startProviderDeletionInventorySAML(t, x, "inventory-retired")
	installNativeProviderDeletionHistory(t, f, false)
	admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
	deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
	if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("commit the exact target provider tombstone", err)
	}
	if err := admin.RetireUnstartedProviderLogin(ctx, x.start.start.service, profile.ProviderID, deleted.Cascade.CascadeID, retired); err != nil {
		t.Fatal("produce a genuine terminal-looking source with no session issuance", err)
	}
	original, err := identity.ParseCommandID(x.started.TransactionID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[identity.CommandID]ssopg.ProviderDeletionSessionCandidate{
		original: {SourceCommandID: original, IssuanceCommandID: issued.Completion.Binding.CommandID, State: ssopg.ProviderDeletionSessionIssued},
		pending:  {SourceCommandID: pending, State: ssopg.ProviderDeletionSessionUnresolved},
		retired:  {SourceCommandID: retired, State: ssopg.ProviderDeletionSessionUnresolved},
	}
	for source, candidate := range want {
		var completed, issuance bool
		var callback string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT l.completed_at IS NOT NULL,l.callback_command_id,
 EXISTS(SELECT 1 FROM organization_sessions.session_issuances i
 WHERE i.tenant_id=l.tenant_id AND i.command_id=decode(translate(l.callback_command_id,'-_','+/')||'==','base64')
 AND i.purpose='identity.sso.saml-acs')
 FROM sso_providers.login_transactions l WHERE l.tenant_id=$1 AND l.provider_id=$2 AND l.start_command_id=$3`,
			tenant, profile.ProviderID, source).Scan(&completed, &callback, &issuance); err != nil {
			t.Fatal("prove each real original source before reading inventory", err)
		}
		if issuance != (candidate.State == ssopg.ProviderDeletionSessionIssued) || completed != (source != pending) ||
			issuance && callback != string(candidate.IssuanceCommandID) {
			t.Fatal("source terminal appearance does not establish an original session issuance")
		}
	}
	var siblingPersisted, pendingDeletion bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM sso_providers.login_transactions l JOIN organization_sessions.session_issuances i
 ON i.tenant_id=l.tenant_id AND i.command_id=decode(translate(l.callback_command_id,'-_','+/')||'==','base64')
 WHERE l.tenant_id=$1 AND l.provider_id=$2 AND i.session_id=$3 AND i.purpose='identity.sso.saml-acs'),
 EXISTS(SELECT 1 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.provider_id=$4 AND NOT p.enabled AND c.state='pending' AND c.generation=$5
 AND c.cascade_id=decode(translate($6,'-_','+/')||'==','base64')
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=c.cascade_id)
 AND NOT EXISTS(SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))`,
		tenant, sibling.Profile.ProviderID, sibling.Session.SessionID, profile.ProviderID, deleted.Cascade.Generation,
		string(deleted.Cascade.CascadeID)).Scan(&siblingPersisted, &pendingDeletion); err != nil || !siblingPersisted || !pendingDeletion {
		t.Fatal("prove a genuine other-provider issuance and exact still-unacknowledged target tombstone", err)
	}
	readDomain := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY l.start_command_id) FROM sso_providers.login_transactions l),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM organization_sessions.sessions s),
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.family_id) FROM organization_sessions.families g),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.command_id) FROM organization_sessions.session_issuances i),
 (SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.provider_id) FROM sso_providers.providers p),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.cascade_id) FROM sso_providers.provider_deletion_cascades c),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.cascade_id,u.consumer_id) FROM sso_providers.provider_deletion_consumers u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM outbox_messages e)
 )::text)`).Scan(&digest); err != nil {
			t.Fatal("fingerprint source, session, identity and deletion state without disclosing custody", err)
		}
		return digest
	}
	before := readDomain()
	query := ssopg.ProviderDeletionSessionCandidateQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 1}
	if page, err := admin.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query); !errors.Is(err, sso.ErrUnavailable) || len(page.Candidates) != 0 || page.NextAfter != "" {
		t.Fatal("the reader must deny instead of scanning without the installed SP index", err)
	}
	installProviderDeletionInventoryIndexes(t, f, ssopg.ProviderDeletionSessionInventoryMigrationSource{SPVersion: 860})
	seen := make(map[identity.CommandID]bool)
	unresolvedContinuation := false
	for pageNumber := 0; pageNumber < 4; pageNumber++ {
		page, err := admin.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
		if err != nil || len(page.Candidates) != 1 {
			t.Fatal("bounded SP inventory must return every target source, not only positive issuances", err)
		}
		candidate := page.Candidates[0]
		expected, exists := want[candidate.SourceCommandID]
		if !exists || seen[candidate.SourceCommandID] || candidate != expected ||
			query.After != "" && candidate.SourceCommandID <= query.After {
			t.Fatal("inventory crossed provider scope, lost unresolved state or repeated/reordered a source")
		}
		seen[candidate.SourceCommandID] = true
		if len(seen) == len(want) {
			if page.NextAfter != "" {
				t.Fatal("the exhausted source stream must not advertise another page")
			}
			break
		}
		if page.NextAfter != candidate.SourceCommandID {
			t.Fatal("continuation must advance by the source even when no issuance is proven")
		}
		unresolvedContinuation = unresolvedContinuation || candidate.State == ssopg.ProviderDeletionSessionUnresolved
		query.After = page.NextAfter
	}
	if len(seen) != len(want) || !unresolvedContinuation {
		t.Fatal("one-row pages failed to retain unresolved sources and their continuation")
	}
	query.Limit = 64
	page, err := admin.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	if err != nil || len(page.Candidates) != 1 || page.NextAfter != "" {
		t.Fatal("the maximum accepted limit must preserve the same exclusive source cursor", err)
	}
	query.After = page.Candidates[0].SourceCommandID
	page, err = admin.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	if err != nil || len(page.Candidates) != 0 || page.NextAfter != "" {
		t.Fatal("an exhausted exclusive source cursor must return an empty terminal page", err)
	}
	query.After = ""
	for _, limit := range []uint16{0, 65} {
		query.Limit = limit
		page, err := admin.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
		if !errors.Is(err, sso.ErrInvalidInput) || len(page.Candidates) != 0 || page.NextAfter != "" {
			t.Fatal("reject an out-of-contract page bound without disclosing candidates", err)
		}
	}
	query.Limit = 1
	for _, selection := range []struct {
		provider   sso.ProviderID
		generation uint64
	}{
		{profile.ProviderID, deleted.Cascade.Generation + 1},
		{sibling.Profile.ProviderID, deleted.Cascade.Generation},
	} {
		page, err := admin.ListProviderDeletionSessionCandidates(ctx, selection.provider, deleted.Cascade.CascadeID, selection.generation, query)
		if !errors.Is(err, sso.ErrForbidden) || len(page.Candidates) != 0 || page.NextAfter != "" {
			t.Fatal("wrong generation or provider must not expose any source correlation", err)
		}
	}
	denied := nativeProviderDeletionService(t, x.start.start.enable.base, true)
	page, err = denied.ListProviderDeletionSessionCandidates(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
	if !errors.Is(err, sso.ErrForbidden) || len(page.Candidates) != 0 || page.NextAfter != "" {
		t.Fatal("a currently denied operator must not enumerate source correlations", err)
	}
	t.Run("non-issuance", func(t *testing.T) {
		observer, ok := any(admin).(providerDeletionSessionNonIssuanceObserver)
		if !ok {
			t.Fatal("native deletion has no exact read-only session non-issuance observation")
		}
		for _, test := range []struct {
			name      string
			source    identity.CommandID
			nonIssued bool
		}{
			{name: "retired-unclaimed", source: retired, nonIssued: true},
			{name: "issued", source: original},
			{name: "pending", source: pending},
		} {
			t.Run(test.name, func(t *testing.T) {
				query := ssopg.ProviderDeletionSessionNonIssuanceQuery{
					Source: ssopg.ProviderDeletionSessionSP, SourceCommandID: test.source, Login: x.start.start.service,
				}
				got, err := observer.ObserveProviderDeletionSessionNonIssuance(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, query)
				if err != nil || got != test.nonIssued {
					t.Fatal("exact SP observation must distinguish native terminal non-issuance from issued or pending custody", err)
				}
			})
		}
		exact := ssopg.ProviderDeletionSessionNonIssuanceQuery{
			Source: ssopg.ProviderDeletionSessionSP, SourceCommandID: retired, Login: x.start.start.service,
		}
		for _, test := range []struct {
			name       string
			provider   sso.ProviderID
			generation uint64
		}{
			{name: "wrong-generation", provider: profile.ProviderID, generation: deleted.Cascade.Generation + 1},
			{name: "wrong-provider", provider: sibling.Profile.ProviderID, generation: deleted.Cascade.Generation},
		} {
			t.Run(test.name, func(t *testing.T) {
				got, err := observer.ObserveProviderDeletionSessionNonIssuance(ctx, test.provider, deleted.Cascade.CascadeID, test.generation, exact)
				if !errors.Is(err, sso.ErrForbidden) || got {
					t.Fatal("an out-of-scope deletion observation must deny without disclosing non-issuance", err)
				}
			})
		}
		t.Run("denied-operator", func(t *testing.T) {
			observer, ok := any(denied).(providerDeletionSessionNonIssuanceObserver)
			if !ok {
				t.Fatal("native deletion has no exact read-only session non-issuance observation")
			}
			got, err := observer.ObserveProviderDeletionSessionNonIssuance(ctx, profile.ProviderID, deleted.Cascade.CascadeID, deleted.Cascade.Generation, exact)
			if !errors.Is(err, sso.ErrForbidden) || got {
				t.Fatal("a currently denied operator must not observe exact source non-issuance", err)
			}
		})
	})
	if readDomain() != before || x.calls != 1 {
		t.Fatal("read-only enumeration or exact observation changed native custody, session authority, audit/outbox or deletion acknowledgements")
	}
}

func installProviderDeletionInventoryIndexes(t *testing.T, f *orgFixture, source ssopg.ProviderDeletionSessionInventoryMigrationSource) {
	t.Helper()
	steps, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal("load the explicitly selected inventory migration", err)
	}
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal("borrow the isolated migration connection", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(f.ctx, "SET lock_timeout='5s'"); err != nil {
		t.Fatal("bound lock acquisition on the migration connection", err)
	}
	defer func() {
		if _, err := conn.Exec(f.ctx, "RESET lock_timeout"); err != nil {
			t.Error("restore the fixture migration connection", err)
		}
	}()
	for _, step := range steps {
		if _, err := conn.Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("apply one native concurrent index outside a transaction", err)
		}
	}
}

func startProviderDeletionInventorySAML(t *testing.T, x *nativeSAMLCallbackFixture, correlation string) identity.CommandID {
	t.Helper()
	prepared, err := x.start.start.flowIssuer.Prepare(session.PreAuthPrepareInput{
		CommandID: commandID(t), TenantID: x.start.start.config.TenantID, CorrelationID: correlation,
		Remember: x.start.start.originalFlow.Intent.Remember,
	})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := x.start.start.flowIssuer.Issue(x.start.start.enable.f.ctx, prepared)
	if err != nil || flow.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("issue genuine fresh exact-ACS browser custody", err)
	}
	bound, err := flow.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := flow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	browser := x.start.start.browser
	browser.FlowID, browser.FlowCookie = bound.Binding.ID, authentication.NewBearerCredential(wire)
	started, err := x.start.start.service.SigninStartSAML(x.start.start.enable.f.ctx, x.start.request, browser)
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit a distinct same-provider source without completing its callback", err)
	}
	source, err := identity.ParseCommandID(started.TransactionID)
	if err != nil || started.TransactionID == x.started.TransactionID {
		t.Fatal("fresh browser custody must produce a distinct original source command", err)
	}
	return source
}
