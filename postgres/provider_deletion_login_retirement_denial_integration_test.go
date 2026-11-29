//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestNativeProviderDeletionUnstartedLoginRetirementDenials(t *testing.T) {
	for _, refusal := range []string{"legal-hold", "retired-callback-claim"} {
		t.Run(refusal, func(t *testing.T) {
			x := newNativeCallbackJourneyFixture(t, "success")
			f := x.start.enable.f
			installNativeProviderDeletionHistory(t, f, true)
			start, err := identity.ParseCommandID(x.started.TransactionID)
			if err != nil {
				t.Fatal("read the original committed login start", err)
			}
			var callback, versionText string
			var pending bool
			var original []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT callback_command_id,provider_version::text,
 completed_at IS NULL AND verifier_envelope IS NOT NULL AND octet_length(binding_envelope)>0,to_jsonb(l)
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
				string(x.start.config.TenantID), string(start)).Scan(&callback, &versionText, &pending, &original); err != nil || !pending {
				t.Fatal("establish genuine outstanding browser custody", err)
			}
			defer clear(original)
			version, err := strconv.ParseUint(versionText, 10, 64)
			if err != nil || version == 0 {
				t.Fatal("read the original provider revision", err)
			}
			command, err := base64.RawURLEncoding.Strict().DecodeString(callback)
			if err != nil || len(command) != 16 {
				t.Fatal("read the original global callback identity", err)
			}
			var claimed bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (
 SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`, command).Scan(&claimed); err != nil || claimed {
				t.Fatal("a fresh native start already claimed its future callback", err)
			}
			provider := sso.ProviderID(x.started.ProviderID)
			if refusal == "legal-hold" {
				updated, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=true,deletion_legal_hold_version=2
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
					string(x.start.config.TenantID), string(x.start.enable.proof.OrganizationID), string(provider))
				if err != nil || updated.RowsAffected() != 1 {
					t.Fatal("establish the durable provider hold before deletion admission", err)
				}
			} else {
				// The pinned kernel claim schema retains retired global identities
				// without scoped payload; absence of a journal is not an unused ID.
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired)
 VALUES($1,true)`, command); err != nil {
					t.Fatal("retain an already retired global callback identity", err)
				}
			}

			admin := nativeProviderDeletionService(t, x.start.enable.base, false)
			deleted, err := admin.ProviderDelete(f.ctx, sso.ProviderDeleteRequest{ProviderID: string(provider), ExpectedVersion: version})
			if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("admit the exact native provider deletion", err)
			}
			var originalRetained bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(l)=$3::jsonb
 FROM sso_providers.login_transactions l WHERE tenant_id=$1 AND start_command_id=$2`,
				string(x.start.config.TenantID), string(start), original).Scan(&originalRetained); err != nil || !originalRetained {
				t.Fatal("deletion admission changed the original outstanding browser custody", err)
			}
			var held bool
			var holdVersion, cascadeState string
			var pendingConsumers, terminalEvents int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT legal_hold,legal_hold_version::text,state,
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u
   WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation AND u.state='pending'),
 (SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.provider_deletion_cascades c
 WHERE cascade_id=decode(translate($1,'-_','+/')||'==','base64') AND generation=1`, string(deleted.Cascade.CascadeID)).
				Scan(&held, &holdVersion, &cascadeState, &pendingConsumers, &terminalEvents); err != nil ||
				held != (refusal == "legal-hold") || held && holdVersion != "2" || cascadeState != "pending" || pendingConsumers != 9 || terminalEvents != 0 {
				t.Fatal("deletion did not commit its original hold and pending consumer set", err)
			}

			readState := func() []byte {
				t.Helper()
				var state []byte
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'login',to_jsonb(l),
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.command_id=$3),
 'callback',(SELECT jsonb_agg(to_jsonb(j)) FROM identity.commands j WHERE j.command_id=$3),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p
   WHERE p.tenant_id=l.tenant_id AND p.organization_id=l.organization_id AND p.provider_id=l.provider_id),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c
   WHERE c.cascade_id=decode(translate($4,'-_','+/')||'==','base64') AND c.generation=1),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u
   WHERE u.cascade_id=decode(translate($4,'-_','+/')||'==','base64') AND u.generation=1),
 'terminal_events',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'))
 FROM sso_providers.login_transactions l WHERE l.tenant_id=$1 AND l.start_command_id=$2`,
					string(x.start.config.TenantID), string(start), command, string(deleted.Cascade.CascadeID)).Scan(&state); err != nil {
					t.Fatal("observe exact login custody, global callback and pending deletion state", err)
				}
				return state
			}
			before := readState()
			defer clear(before)
			effects := nativeCallbackJourneyDenialEffects(t, x, callback, command)
			retirer, ok := any(admin).(unstartedProviderLoginRetirer)
			if !ok {
				t.Fatal("native deletion has no operation for retiring unstarted login custody")
			}
			for range 2 {
				if err := retirer.RetireUnstartedProviderLogin(f.ctx, x.start.service, provider, deleted.Cascade.CascadeID, start); err == nil {
					t.Fatal("retirement accepted held custody or an already claimed global callback")
				}
				after := readState()
				unchanged := bytes.Equal(after, before)
				clear(after)
				if !unchanged || x.posts.Load() != 0 || nativeCallbackJourneyDenialEffects(t, x, callback, command) != effects {
					t.Fatal("refused retirement changed original custody, callback ownership or pending deletion, or produced provider/login effects")
				}
			}
		})
	}
}
