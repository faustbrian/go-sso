//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type deletedProviderSAMLLogoutSubjectRetirer interface {
	RetireSAMLLogoutSubject(context.Context, sso.ProviderID, organization.CascadeID, identity.CommandID, identity.CommandID) error
}

type nativeSAMLLogoutCleanupQueryPolicy struct {
	nativeSAMLLogoutStartPolicy
	deny atomic.Bool
}

func (p *nativeSAMLLogoutCleanupQueryPolicy) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: caller.PolicyRevision}, nil
	}
	return p.nativeSAMLLogoutStartPolicy.Decide(ctx, caller)
}

func TestNativeProviderDeletionRetiresOnlyCommittedLocalSAMLLogoutSubject(t *testing.T) {
	for _, mode := range []string{"retire", "current-hold", "frozen-hold"} {
		t.Run(mode, func(t *testing.T) {
			start := newSAMLStartFixture(t)
			f := start.start.enable.f
			tenant := string(start.start.config.TenantID)
			const originalMember = "member"
			f.seedUser(t, identity.TenantID(tenant), originalMember)
			var rawVersion string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(start.profiles[0].OrganizationID)).Scan(&rawVersion); err != nil {
				t.Fatal("read the exact organization before adding the distinct SAML member", err)
			}
			version, err := strconv.ParseUint(rawVersion, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			f.add(t, tenant, originalMember, organization.RoleMember, version)
			x := newNativeSAMLCallbackFixtureForLinkedUser(t, start, originalMember)
			loginConfig := x.start.start.config
			ctx := f.ctx
			revocation, err := (sessionpg.RevokeOneMigrationSource{Base: sessionpg.RevocationMigrationSource{
				Base: sessionpg.MigrationSource{Schema: loginConfig.Session.Schema, Version: 20}, Version: 370,
			}, Version: 432}).Load(ctx)
			if err != nil || len(revocation) != 3 || revocation[2].Version() != 432 {
				t.Fatal("load the native single-session revocation tail", err)
			}
			installSAMLIDPStorage(t, f, migrationList(revocation[2:]))
			installSAMLIDPStorage(t, f, sessionpg.SSOSAMLLogoutStartMigrationSource{Schema: loginConfig.Session.Schema,
				Version: 433, ValidationVersion: 434, PreviousConstraint: "session_revocations_purpose_check"})
			installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectMigrationSource{Version: 435})
			installNativeProviderDeletionHistory(t, f, false)
			custody, err := ssopg.NewSAMLLogoutSubjectCustody(ssopg.SAMLLogoutSubjectCustodyConfig{
				KeyReference: loginConfig.KeyReference, CurrentMatchKey: 1, MatchKeys: map[uint32][32]byte{1: {0xa2}},
			})
			if err != nil {
				t.Fatal(err)
			}
			cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal(err)
			}
			verifications := 0
			completion, err := ssopg.NewProviderSAMLLoginCompletionServiceWithLogoutSubject(x.start.start.service, ssopg.ProviderSAMLLoginCompletionConfig{
				Audience: "native-saml-app", PolicyNamespace: "users", CSRFKey: x.csrf,
				Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: x.lookup, TokenSize: 32, Cookie: cookie},
			}, func(_ context.Context, in ssopg.SAMLResponseVerificationInput) (ssopg.SAMLVerifiedLoginResponse, error) {
				verifications++
				const format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
				const index = "native-deleted-provider-original-session-index"
				until := in.Now.Add(time.Minute)
				return ssopg.SAMLVerifiedLoginResponse{
					Evidence: ssopg.SAMLVerifiedResponse{ResponseID: nativeSAMLCallbackResponseID, AssertionID: nativeSAMLCallbackAssertionID,
						ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index, AssertionExpiresAt: until, ValidUntil: until},
					LogoutSubject: ssopg.SAMLLogoutSubject{ProviderSubject: nativeSAMLCallbackSubject, SubjectFormat: format, SessionIndex: index,
						NameQualifier: in.IdentityProviderEntityID, SPNameQualifier: in.SPEntityID},
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			completion, err = completion.WithLogoutSubjectCustody(custody)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := completion.SigninCallback(ctx, x.request)
			if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted || issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || verifications != 1 {
				t.Fatal("commit original subject custody through the native SAML callback", err)
			}
			exact, err := issued.Issuance.Session.Bindings()
			if err != nil || exact.UserID != originalMember {
				t.Fatal("the original SAML user must be distinct from the deletion owner", err)
			}
			issuance := issued.Completion.Binding.CommandID
			bearer, err := issued.Issuance.Token.Reveal()
			if err != nil || bearer == "" {
				t.Fatal("obtain the original acknowledged cookie", err)
			}
			var originalSubject []byte
			var anchored bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s),
 s.organization_id=$3 AND s.provider_id=$4 AND s.user_id=$5 AND s.family_id=$6
 AND s.issuance_command_id=decode(translate($7,'-_','+/')||'==','base64')
 AND s.issuance_purpose='identity.sso.saml-acs' AND octet_length(s.subject_envelope)>0
 AND octet_length(s.subject_digest)=32 AND octet_length(s.session_index_digest)=32
 FROM sso_providers.saml_logout_subjects s WHERE s.tenant_id=$1 AND s.session_id=$2`,
				exact.TenantID, exact.SessionID, x.start.profiles[0].OrganizationID, x.request.ProviderID,
				exact.UserID, exact.FamilyID, string(issuance)).Scan(&originalSubject, &anchored); err != nil || !anchored {
				t.Fatal("retain the exact native issuance, session and original encrypted subject", err)
			}
			defer clear(originalSubject)
			organizations, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			selection := sessionpg.SSOSAMLSessionAdmission{Profile: sessionpg.IdentifierAdmissionConfig{
				GlobalAuthorityID: loginConfig.GlobalAuthorityID, PolicyNamespace: "users", Audience: exact.Audience,
				AuthenticationMethod: "sso-saml", CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}, Authority: organizations}
			validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: exact.Audience,
				LookupKeys: []session.DigestKey{x.lookup}, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond}
			reader, err := sessionpg.NewSelectedSessionServiceWithSSOSAML(f.pool, sessionpg.SelectedSessionServiceConfig{
				Repository: loginConfig.Session, Validation: validation}, selection, nil)
			if err != nil {
				t.Fatal(err)
			}
			get := nativeProviderLogoutGetRequest(t, exact.TenantID, bearer)
			if got, err := reader.Get(ctx, get); err != nil || !got.Authenticated {
				t.Fatal("original SAML cookie must authenticate before local logout", err)
			}
			userPolicy := nativeSAMLLogoutStartPolicy{tenant: exact.TenantID, user: exact.UserID}
			policy := kernel.CommandQueryPolicy{Authorization: userPolicy,
				Clock: clock.System{}, PolicyVersion: 1}
			receiptPolicy := &nativeSAMLLogoutCleanupQueryPolicy{nativeSAMLLogoutStartPolicy: userPolicy}
			queryPolicy := policy
			queryPolicy.Authorization = receiptPolicy
			loginConfig.Coordinator.QueryPolicy, loginConfig.Coordinator.AdmissionPolicy = &queryPolicy, &policy
			loginConfig.RequestKeys.Policy = policy
			logoutKeys, err := kernel.NewRequestKeyConfig("native-sso-login", [32]byte{0xaa}, policy)
			if err != nil {
				t.Fatal(err)
			}
			login, err := ssopg.NewProviderLoginServiceWithSAML(x.start.router, loginConfig, x.start.profiles, x.start.sign)
			if err != nil {
				t.Fatal(err)
			}
			logout, err := ssopg.NewProviderSAMLLogoutServiceWithRequestKeys(login, ssopg.ProviderSAMLLogoutConfig{
				Session: validation, Admission: selection, CSRFKeys: []session.CSRFKey{x.csrf},
				FinalRedirectAllowlist: []string{nativeLogoutFinalRedirect}}, logoutKeys)
			if err != nil {
				t.Fatal(err)
			}
			profile := x.start.profiles[0]
			if changed, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers
 SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, exact.TenantID, profile.OrganizationID, profile.ProviderID); err != nil || changed.RowsAffected() != 1 {
				t.Fatal("disable the installed IdP without changing its original metadata version", err)
			}
			key, err := identity.NewIdempotencyKey([]byte("native-provider-deletion-original-local-saml-logout"))
			if err != nil {
				t.Fatal(err)
			}
			request := ssopg.ProviderLogoutStartRequest{ProviderID: string(profile.ProviderID), IdempotencyKey: key, FinalRedirect: nativeLogoutFinalRedirect}
			browser := ssopg.ProviderLogoutBrowser{Session: authentication.NewBearerCredential(bearer), CSRF: issued.CSRF, Origin: loginConfig.Origin}
			closed, err := logout.Start(ctx, request, browser)
			if err != nil || !closed.LocalOnly || closed.Completion.Outcome != identity.CommitOutcomeCommitted ||
				closed.LocalRevocation.Validate() != nil || !closed.LocalRevocation.Committed || closed.LocalRevocation.ReconciliationRequired ||
				closed.LocalRevocation.SessionID != exact.SessionID || closed.LocalRevocation.Version != exact.Version+1 {
				t.Fatal("canonically commit native local logout of the original SAML cookie", err)
			}
			recovered, err := logout.Start(ctx, request, browser)
			if err != nil || recovered.Completion.Binding != closed.Completion.Binding || recovered.LocalRevocation != closed.LocalRevocation {
				t.Fatal("recover the original canonical committed logout rather than infer it from expiry", err)
			}
			if got, err := reader.Get(ctx, get); err != nil || got.Authenticated {
				t.Fatal("the original cookie must be revoked before subject retirement", err)
			}
			setHold := func(held bool) {
				t.Helper()
				if changed, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers
 SET deletion_legal_hold=$4,deletion_legal_hold_version=deletion_legal_hold_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, exact.TenantID, profile.OrganizationID, profile.ProviderID, held); err != nil || changed.RowsAffected() != 1 {
					t.Fatal("set the current provider hold without forging a cascade outcome", err)
				}
			}
			if mode == "frozen-hold" {
				setHold(true)
			}
			admin := nativeProviderDeletionService(t, x.start.start.enable.base, false)
			deleted, err := admin.ProviderDelete(ctx, sso.ProviderDeleteRequest{ProviderID: string(profile.ProviderID), ExpectedVersion: profile.ProviderVersion})
			if err != nil || deleted.Cascade.Validate() != nil || deleted.Cascade.Generation != 1 || deleted.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("commit the exact native provider deletion tombstone", err)
			}
			if mode == "frozen-hold" {
				setHold(false)
			} else if mode == "current-hold" {
				setHold(true)
			}
			var fenced, intact bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=c.cascade_id AND p.metadata_version=c.aggregate_version
 AND c.state='pending' AND c.generation=1 AND p.deletion_legal_hold=$6 AND c.legal_hold=$7
 AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 AND (SELECT count(*)=9 AND bool_and(u.state='pending') FROM sso_providers.provider_deletion_consumers u
  WHERE u.cascade_id=c.cascade_id AND u.generation=c.generation)
 AND NOT EXISTS (SELECT 1 FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
 to_jsonb(s)=$5::jsonb
 FROM sso_providers.providers p JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
 JOIN sso_providers.saml_logout_subjects s ON (s.tenant_id,s.organization_id,s.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 WHERE p.tenant_id=$1 AND p.provider_id=$2 AND c.cascade_id=decode(translate($3,'-_','+/')||'==','base64') AND s.session_id=$4`,
				exact.TenantID, profile.ProviderID, string(deleted.Cascade.CascadeID), exact.SessionID, originalSubject,
				mode == "current-hold", mode == "frozen-hold").Scan(&fenced, &intact); err != nil || !fenced || !intact {
				t.Fatal("prove exact committed deletion, independent hold authorities and unchanged original subject", err)
			}

			readPreserved := func() []byte {
				t.Helper()
				var state []byte
				if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.command_id IN ($1,$2)),
 'claims',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.command_id) FROM identity.identity_command_id_claims g WHERE g.command_id IN ($1,$2)),
 'request_keys',(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.command_id) FROM identity.request_key_mappings k WHERE k.command_id IN ($1,$2)),
 'issuance',(SELECT to_jsonb(i) FROM organization_sessions.session_issuances i WHERE i.command_id=$1),
 'revocation',(SELECT to_jsonb(r) FROM organization_sessions.session_revocations r WHERE r.command_id=$2),
 'provider',(SELECT to_jsonb(p) FROM sso_providers.providers p WHERE p.tenant_id=$3 AND p.provider_id=$4),
 'cascade',(SELECT to_jsonb(c) FROM sso_providers.provider_deletion_cascades c WHERE c.cascade_id=$5),
 'consumers',(SELECT jsonb_agg(to_jsonb(u) ORDER BY u.consumer_id) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=$5),
 'terminal_events',(SELECT count(*) FROM outbox_messages WHERE topic='enterprise_provider.deleted.v1'),
 'other_subjects',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.tenant_id,s.session_id) FROM sso_providers.saml_logout_subjects s WHERE NOT (s.tenant_id=$3 AND s.session_id=$6)))`,
					x.binary, nativeSAMLRetirementIDBytes(t, string(closed.Completion.Binding.CommandID)), exact.TenantID,
					profile.ProviderID, nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID)), exact.SessionID).Scan(&state); err != nil {
					t.Fatal("observe original receipts, immutable request input and pending deletion consumers", err)
				}
				return state
			}
			// The sso deletion consumer stays pending on the unretired subject.
			ackAdmin := selectSSOOIDCAcknowledgement(t, admin)
			if mode == "retire" {
				// Composed subject custody includes its retirement migration.
				installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 826, ValidationVersion: 827})
				installSSOSubjectRetirementBasis(t, f, loginConfig.Session.Schema, 828)
				installSSOOIDCAcknowledgementSchema(t, oidcCredentialRetirementFixture{f: f})
				placeholder, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				if pending, err := withFixtureSSOCustody(t, ackAdmin, f.pool).ApplyProviderDeletionSSOAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, placeholder, ""); err != nil ||
					!slices.Contains(pending.Pending, "saml-logout-subject") {
					t.Fatal("the unretired SAML logout subject did not keep the sso consumer pending", pending.Pending, err)
				}
			}
			preserved := readPreserved()
			defer clear(preserved)
			assertPreserved := func() {
				t.Helper()
				after := readPreserved()
				defer clear(after)
				if !bytes.Equal(preserved, after) || verifications != 1 {
					t.Fatal("subject retirement changed original receipts, request input, another subject or provider deletion acknowledgements")
				}
			}
			assertSubjectIntact := func() {
				t.Helper()
				var intact bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (to_jsonb(s)-ARRAY['retired_at','retirement_command_id','retirement_cascade_id','local_logout_command_id','retirement_basis'])=$3::jsonb
 AND retired_at IS NULL AND retirement_command_id IS NULL AND retirement_cascade_id IS NULL AND local_logout_command_id IS NULL
 FROM sso_providers.saml_logout_subjects s
 WHERE s.tenant_id=$1 AND s.session_id=$2`, exact.TenantID, exact.SessionID, originalSubject).Scan(&intact); err != nil || !intact {
					t.Fatal("refused retirement changed the original encrypted subject", err)
				}
				assertPreserved()
			}
			// The interface assertion is deliberately after native setup: baseline
			// RED must identify the absent operation, not an invented migration.
			retirer, ok := any(admin).(deletedProviderSAMLLogoutSubjectRetirer)
			if !ok {
				t.Fatal("native deletion cannot retire original SAML subject custody after its canonical committed local logout")
			}
			if mode != "retire" {
				installSAMLIDPStorage(t, f, ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 826, ValidationVersion: 827})
				if err := retirer.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, closed.Completion.Binding.CommandID); !errors.Is(err, sso.ErrForbidden) {
					t.Fatal("a current or frozen legal hold permitted subject retirement", err)
				}
				assertSubjectIntact()
				return
			}
			if err := retirer.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, issuance); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("a committed issuance receipt was accepted as local logout proof", err)
			}
			assertSubjectIntact()
			if err := retirer.RetireSAMLLogoutSubject(ctx, "other-provider", deleted.Cascade.CascadeID, issuance, closed.Completion.Binding.CommandID); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("an unrelated provider selected the original subject", err)
			}
			assertSubjectIntact()
			denied, ok := any(nativeProviderDeletionService(t, x.start.start.enable.base, true)).(deletedProviderSAMLLogoutSubjectRetirer)
			if !ok {
				t.Fatal("configured deletion owner lost the retirement operation")
			}
			if err := denied.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, closed.Completion.Binding.CommandID); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("denied provider deletion authority retired original subject custody", err)
			}
			assertSubjectIntact()
			// The administrator is still authorized, but historical reads as the
			// original cookie holder are denied. Cleanup must not pose as that
			// user or rely on their current permission to read the logout receipt.
			receiptPolicy.deny.Store(true)
			wrongCommand, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			if err := retirer.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, wrongCommand); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("missing local logout was accepted for the original issuance", err)
			}
			assertSubjectIntact()
			var firstTerminal []byte
			defer func() { clear(firstTerminal) }()
			for attempt := range 2 {
				if err := retirer.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, closed.Completion.Binding.CommandID); err != nil {
					t.Fatal("retire and repeat only the original locally logged-out subject", err)
				}
				var terminal []byte
				var retired, conserved, publishedOnce bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT
 retired_at>=issued_at AND octet_length(retirement_command_id)=16
 AND local_logout_command_id=$4 AND retirement_cascade_id=$5
 AND subject_envelope IS NULL AND subject_digest IS NULL AND session_index_digest IS NULL AND match_key_version IS NULL,
 (to_jsonb(s)-ARRAY['retired_at','retirement_command_id','retirement_cascade_id','local_logout_command_id','retirement_basis','subject_envelope','subject_digest','session_index_digest','match_key_version'])
 = ($3::jsonb-ARRAY['subject_envelope','subject_digest','session_index_digest','match_key_version']),
 (SELECT count(*)=1 FROM audit.records WHERE action='identity.sso.saml-logout-subject.retire' AND outcome=1)
 AND (SELECT count(*)=1 FROM outbox_messages WHERE topic='sso.saml_logout_subject.retired.v1'),to_jsonb(s)
 FROM sso_providers.saml_logout_subjects s WHERE tenant_id=$1 AND session_id=$2`,
					exact.TenantID, exact.SessionID, originalSubject, nativeSAMLRetirementIDBytes(t, string(closed.Completion.Binding.CommandID)),
					nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID))).Scan(&retired, &conserved, &publishedOnce, &terminal); err != nil || !retired || !conserved || !publishedOnce {
					t.Fatal("exact retirement did not erase subject data, conserve correlation, and publish just once", err)
				}
				if attempt == 0 {
					firstTerminal = terminal
				} else {
					unchanged := bytes.Equal(firstTerminal, terminal)
					clear(terminal)
					if !unchanged {
						t.Fatal("exact retry replaced the original terminal correlation")
					}
				}
				assertPreserved()
				if got, err := reader.Get(ctx, get); err != nil || got.Authenticated {
					t.Fatal("subject retirement restored the original revoked cookie", err)
				}
			}
			if err := retirer.RetireSAMLLogoutSubject(ctx, profile.ProviderID, deleted.Cascade.CascadeID, issuance, wrongCommand); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("retirement replay accepted a different local logout command", err)
			}
			// Once retired, the subject no longer counts; after the credential
			// erasure and the logout bound, the sso consumer is applied.
			erasure, err := ackAdmin.EraseDeletedProviderCredential(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, "")
			if err != nil {
				t.Fatal("erase the deleted SAML provider's credential", err)
			}
			if _, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.provider_deletion_cascades SET requested_at=requested_at-interval '11 minutes',deadline=deadline-interval '11 minutes' WHERE cascade_id=$1`,
				nativeSAMLRetirementIDBytes(t, string(deleted.Cascade.CascadeID))); err != nil {
				t.Fatal(err)
			}
			applied, err := withFixtureSSOCustody(t, ackAdmin, f.pool).ApplyProviderDeletionSSOAcknowledgement(ctx, profile.ProviderID, deleted.Cascade.CascadeID, 1, erasure.Completion.Binding.CommandID, "")
			if err != nil || len(applied.Pending) != 0 || !applied.Acknowledgement.Valid() || applied.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
				t.Fatal("the drained SAML provider's sso consumer was not applied after its subject retirement", applied.Pending, err)
			}
		})
	}
}

func nativeSAMLRetirementIDBytes(t *testing.T, id string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(decoded) != 16 {
		t.Fatal("decode retained native command or cascade identity", err)
	}
	return decoded
}
