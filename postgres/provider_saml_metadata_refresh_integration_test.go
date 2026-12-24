//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeSAMLMetadataRefreshPreservesActiveProviderAndProof(t *testing.T) {
	certificates := make([][]byte, 2)
	for i := range certificates {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		certificates[i], err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
	}
	start := newSAMLStartFixtureWithBundle(t, nil, certificates[0])
	x := start.start.enable
	pending := newNativeSAMLCallbackFixtureWithStart(t, start)
	before := nativeSAMLIDPPinSnapshot(t, x)
	original := nativeSAMLIDPPinConfiguration(t, x, 3)
	originalProof := nativeMetadataRefreshProof(t, x, 3)
	var keys bytes.Buffer
	for _, certificate := range certificates {
		fmt.Fprintf(&keys, `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, base64.StdEncoding.EncodeToString(certificate))
	}
	document := fmt.Appendf(nil, `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s" validUntil="%s"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`, original.IdP.EntityID, time.Now().UTC().Add(time.Hour).Format(time.RFC3339), keys.String(), original.IdP.RedirectEndpoint)
	// This local fixture models a separately approved document. The request's
	// pin is not used to configure approval in the deployed operation.
	approval := ssopg.SAMLMetadataRefreshApproval{ProviderID: x.request.ProviderID, ProviderVersion: 3, SHA256: sha256.Sum256(document)}
	owner, err := nativeCredentialService(t, x.service).WithSAMLMetadataRefresh(approval)
	if err != nil {
		t.Fatal(err)
	}
	request := nativeMetadataRefreshRequest(t, x, 3, document)
	keyCount := func() int {
		var count int
		if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.sso.provider.credentials-rotate'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	mappingsBefore := keyCount()
	unapproved := nativeMetadataRefreshRequest(t, x, 3, bytes.ReplaceAll(document, []byte("tenant=enterprise"), []byte("tenant=unapproved")))
	if denied, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, unapproved); !errors.Is(err, sso.ErrForbidden) || denied.Active {
		t.Fatal("request-supplied digest supplied its own approval", err)
	}
	if !reflect.DeepEqual(before, nativeSAMLIDPPinSnapshot(t, x)) {
		t.Fatal("unapproved document changed provider state")
	}
	var busy ssopg.SAMLMetadataRefreshBusyError
	if denied, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, request); !errors.As(err, &busy) || denied.Active || denied.ReconciliationRequired {
		t.Fatal("refresh invalidated a live predecessor callback", err)
	}
	if keyCount() != mappingsBefore {
		t.Fatal("known busy refusal admitted a native request-key mapping")
	}
	if !reflect.DeepEqual(before, nativeSAMLIDPPinSnapshot(t, x)) || !bytes.Equal(originalProof, nativeMetadataRefreshProof(t, x, 3)) {
		t.Fatal("live-callback refusal changed provider or proof")
	}
	completed, err := pending.completion.SigninCallback(x.f.ctx, pending.request)
	if err != nil || completed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("refused refresh damaged original callback validity", err)
	}
	// An installed IdP-confirmation owner shares the provider fence but has
	// distinct custody, not an SP login row. Exercise its exact storage SQL.
	installSAMLIDPStorage(t, x.f, ssopg.SAMLIDPConfirmationMigrationSource{Version: 394})
	arrival := samlIDPMigrationCommandBytes(t, x.f, x.proof.TenantID, "identity.sso.saml-idp-prepare")
	completion := samlIDPMigrationCommandBytes(t, x.f, x.proof.TenantID, "identity.sso.saml-idp-init")
	// The pending row's SQL compares issued_at with the database clock, so
	// stamp it from that clock: a host stamp fails whenever the database
	// clock trails the host's by more than the insert's latency.
	var issued time.Time
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT clock_timestamp()`).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	issued = issued.UTC().Truncate(time.Microsecond)
	browser, form := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	idpArgs := []any{string(x.proof.TenantID), arrival, string(x.proof.OrganizationID), x.request.ProviderID, "owner", []byte("synthetic-pending-ciphertext"), int64(1), browser, form, issued, issued.Add(time.Minute), completion}
	if tag, err := x.f.pool.Raw().Exec(x.f.ctx, ssopg.SAMLIDPInsertPendingForTest, idpArgs[:11]...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("stage fixture-owned optional IdP confirmation", err)
	}
	if denied, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, request); !errors.As(err, &busy) || denied.Active || denied.ReconciliationRequired {
		t.Fatal("refresh invalidated pending IdP confirmation", err)
	}
	if keyCount() != mappingsBefore {
		t.Fatal("IdP busy refusal admitted a native request-key mapping")
	}
	if !reflect.DeepEqual(before, nativeSAMLIDPPinSnapshot(t, x)) {
		t.Fatal("IdP confirmation refusal changed provider state")
	}
	if tag, err := x.f.pool.Raw().Exec(x.f.ctx, ssopg.SAMLIDPCompletePendingForTest, idpArgs...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("finish exact fixture-owned optional IdP confirmation", err)
	}
	measureNativeMetadataRefreshQueries(t, x, pending)
	assertNativeMetadataRefreshMappedRaceStaysUnknown(t, x, owner, nativeMetadataRefreshRequest(t, x, 3, document), pending.started.TransactionID)
	refreshed, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, request)
	if err != nil || !refreshed.Active || refreshed.Version != 4 || refreshed.ReconciliationRequired || refreshed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("active overlapping metadata refresh did not commit", err)
	}
	after := nativeSAMLIDPPinSnapshot(t, x)
	want := before
	want.version, want.effects, want.audits, want.events = "4", before.effects+1, before.audits+1, before.events+1
	if !reflect.DeepEqual(after, want) {
		t.Fatal("refresh changed enablement, SP custody, identity or exactly-once effects")
	}
	installed := nativeSAMLIDPPinConfiguration(t, x, 4)
	wantConfiguration := original
	wantConfiguration.IdP.SigningCertificates = certificates
	if !reflect.DeepEqual(installed, wantConfiguration) {
		t.Fatal("refresh did not atomically install the exact approved overlapping set")
	}
	if !bytes.Equal(originalProof, nativeMetadataRefreshProof(t, x, 4)) {
		t.Fatal("active refresh renewed or replaced original enablement proof fields")
	}
	router, err := newProviderRouter(t, x, 4).WithProtocolRegistry()
	if err != nil {
		t.Fatal(err)
	}
	router, err = router.WithSAMLRouteValidation(func(ctx context.Context, bundle []byte, at time.Time) (time.Time, error) {
		if ctx.Err() != nil || !bytes.Equal(bundle, bytes.Repeat([]byte("fixture-activation-SP-signing/"), 2)) {
			return time.Time{}, sso.ErrInvalidInput
		}
		return at.Add(time.Minute), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	routeRequest, err := sso.NewDomainRouteRequest(x.proof.TenantID, x.proof.Domain, sso.ProviderID(request.ProviderID))
	if err != nil {
		t.Fatal(err)
	}
	route, err := router.RouteSAML(x.f.ctx, routeRequest)
	if err != nil {
		t.Fatal("active provider could not route after version-bound proof rewrap", err)
	}
	bound, err := route.Bindings()
	if err != nil || bound.ProviderVersion != 4 || bound.CredentialGeneration != 1 || bound.Proof.ProofVersion != x.proof.ProofVersion {
		t.Fatal("rollover changed route proof or SP credential authority", err)
	}
	stale := request
	stale.CommandID = commandID(t)
	if denied, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, stale); !errors.Is(err, sso.ErrConflict) || denied.Active {
		t.Fatal("new old-version command crossed the current-provider fence", err)
	}
	if retry, err := owner.ProviderSAMLMetadataRefresh(x.f.ctx, request); err != nil || !reflect.DeepEqual(retry, refreshed) {
		t.Fatal("original refresh did not recover its exact committed result", err)
	}
	if !reflect.DeepEqual(after, nativeSAMLIDPPinSnapshot(t, x)) {
		t.Fatal("stale refusal or original retry repeated the refresh")
	}
	plain, err := json.Marshal(x.proof)
	if err != nil || !bytes.Equal(plain, originalProof) {
		t.Fatal("rollover changed original domain proof or freshness", err)
	}
}

func measureNativeMetadataRefreshQueries(t *testing.T, x providerEnableFixture, pending *nativeSAMLCallbackFixture) {
	t.Helper()
	tx, err := x.f.pool.Raw().Begin(x.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(x.f.ctx) }()
	if _, err := tx.Exec(x.f.ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	// Reuse existing rollback-only SAML corpus: 10,000 neighboring providers
	// and retained SP rows plus 1,024 current-version active SP rows.
	populateNativeSAMLCallbackScale(t, x.f, tx, pending)
	tenant, org, provider := string(x.proof.TenantID), string(x.proof.OrganizationID), x.request.ProviderID
	for _, sql := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) SELECT decode(md5('metadata-refresh-pending-'||n::text),'hex'),$1,'identity.sso.saml-idp-prepare',sha256(convert_to('metadata-refresh-pending-'||n::text,'UTF8')),1,decode('01','hex') FROM generate_series(1,5000) n`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT decode(md5('metadata-refresh-pending-'||n::text),'hex'),$1,'identity.sso.saml-idp-prepare' FROM generate_series(1,5000) n`,
	} {
		if _, err := tx.Exec(x.f.ctx, sql, tenant); err != nil {
			t.Fatal("stage retained optional IdP query corpus", err)
		}
	}
	if _, err := tx.Exec(x.f.ctx, `INSERT INTO sso_providers.saml_idp_confirmations(tenant_id,confirmation_id,organization_id,provider_id,user_id,binding_envelope,confirmation_key_version,browser_digest,form_digest,issued_at,expires_at) SELECT $1,decode(md5('metadata-refresh-pending-'||n::text),'hex'),$2,$3,'owner',decode('01','hex'),1,sha256(convert_to('browser-'||n::text,'UTF8')),sha256(convert_to('form-'||n::text,'UTF8')),statement_timestamp()-interval '20 minutes',statement_timestamp()-interval '19 minutes' FROM generate_series(1,5000) n`, tenant, org, provider); err != nil {
		t.Fatal("stage retained optional IdP rows", err)
	}
	if _, err := tx.Exec(x.f.ctx, `ANALYZE sso_providers.providers; ANALYZE sso_providers.credentials; ANALYZE sso_providers.login_transactions; ANALYZE sso_providers.saml_idp_confirmations`); err != nil {
		t.Fatal(err)
	}
	var metadata, proof []byte
	var mapping string
	if err := tx.QueryRow(x.f.ctx, `SELECT metadata_configuration_envelope,enablement_proof,metadata_mapping_version::text FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, tenant, org, provider).Scan(&metadata, &proof, &mapping); err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		name, sql string
		args      []any
	}{
		{"preflight/provider", ssopg.SAMLRefreshProviderPreflightForTest, []any{tenant, org, provider}},
		{"preparation/provider", ssopg.SAMLRefreshProviderPreparationForTest, []any{tenant, org, provider}},
		{"live/sp", ssopg.SAMLRefreshLiveLoginForTest, []any{tenant, org, provider, "3"}},
		{"live/idp", ssopg.SAMLRefreshLiveIDPConfirmationForTest, []any{tenant, org, provider}},
		{"apply/provider", ssopg.SAMLRefreshApplyForTest, []any{tenant, org, provider, "4", metadata, mapping, "3", proof}},
	} {
		// Keep the first sample as warmup; retain the next three unchanged
		// samples rather than infer a latency bound from a single execution.
		for sample := range 4 {
			sampleName := fmt.Sprintf("%s sample=%d warmup=%t", query.name, sample, sample == 0)
			if _, err := tx.Exec(x.f.ctx, "SAVEPOINT metadata_refresh_plan"); err != nil {
				t.Fatal(err)
			}
			description, err := tx.Conn().Prepare(x.f.ctx, "", query.sql)
			if err != nil || len(description.ParamOIDs) != len(query.args) {
				t.Fatal("describe exact native refresh bindings", query.name, err)
			}
			var raw []byte
			if err := tx.QueryRow(x.f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.args...).Scan(&raw); err != nil {
				t.Fatal("measure exact refresh query", query.name, err)
			}
			var plans []struct {
				Plan      nativeOAuth2CallbackPlan `json:"Plan"`
				Execution float64                  `json:"Execution Time"`
			}
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode native refresh plan", err)
			}
			var describe func(nativeOAuth2CallbackPlan)
			describe = func(node nativeOAuth2CallbackPlan) {
				if node.RelationName != "" {
					t.Logf("%s relation=%s node=%s index=%s rows=%.0f filtered=%.0f", sampleName, node.RelationName, node.NodeType, node.IndexName, node.ActualRows, node.FilteredRows)
				}
				for _, child := range node.ChildPlans {
					describe(child)
				}
			}
			describe(plans[0].Plan)
			t.Logf("%s exact bindings OIDs=%v execution=%.3fms (rollback-only neighboring/SP corpus and 5,000 retained IdP rows; no production latency claim)", sampleName, description.ParamOIDs, plans[0].Execution)
			if _, err := tx.Exec(x.f.ctx, "ROLLBACK TO SAVEPOINT metadata_refresh_plan; RELEASE SAVEPOINT metadata_refresh_plan"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func assertNativeMetadataRefreshMappedRaceStaysUnknown(t *testing.T, x providerEnableFixture, owner *ssopg.ProviderCredentialsService, request ssopg.ProviderSAMLMetadataRefreshRequest, completedStart string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(x.f.ctx, 5*time.Second)
	defer cancel()
	hold, err := x.f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = hold.Rollback(cleanup)
	}()
	var holder uint32
	if err := hold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(ctx, `SELECT 1 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 FOR UPDATE`, string(x.proof.TenantID), string(x.proof.OrganizationID), request.ProviderID); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result sso.ProviderCredentialsRotateResult
		err    error
	}
	finished := false
	results := make(chan outcome, 1)
	go func() {
		result, err := owner.ProviderSAMLMetadataRefresh(ctx, request)
		results <- outcome{result, err}
	}()
	defer func() {
		cancel()
		if !finished {
			<-results
		}
	}()
	for {
		var waiting bool
		if err := x.f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND $1::int=ANY(pg_blocking_pids(pid)) AND query LIKE '%FOR UPDATE OF p%')`, holder).Scan(&waiting); err != nil {
			t.Fatal("observe the exact final provider fence", err)
		}
		if waiting {
			break
		}
		select {
		case early := <-results:
			finished = true
			t.Fatal("refresh finished before its authoritative provider fence", early.err)
		case <-ctx.Done():
			t.Fatal("refresh did not reach provider-lock race boundary", ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	// This rollback-safe fixture models admission becoming visible just before
	// the waiting writer obtains the provider lock. It grants no login authority
	// and is never consumed as a callback; the actual predecessor completed above.
	const stage = `INSERT INTO sso_providers.login_transactions(tenant_id,organization_id,provider_id,provider_version,credential_generation,mapping_version,start_command_id,callback_command_id,protocol,state_key_version,state_digest,pkce_key_version,pkce_commitment,binding_envelope,verifier_envelope,issued_at,expires_at)
 SELECT tenant_id,organization_id,provider_id,provider_version,credential_generation,mapping_version,'metadata-refresh-race-start-'||$2::text,'metadata-refresh-race-callback-'||$2::text,'saml',state_key_version,sha256(convert_to('metadata-refresh-race-'||$2::text,'UTF8')),NULL,NULL,binding_envelope,NULL,statement_timestamp()-interval '1 second',statement_timestamp()+interval '1 minute'
 FROM sso_providers.login_transactions WHERE start_command_id=$1`
	if tag, err := hold.Exec(ctx, stage, completedStart, string(request.CommandID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("stage the exact provider-version race", err)
	}
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	observed := <-results
	finished = true
	var unknown identity.UnknownCommitError
	var busy ssopg.SAMLMetadataRefreshBusyError
	if !errors.As(observed.err, &unknown) || errors.As(observed.err, &busy) || !observed.result.ReconciliationRequired || observed.result.Active || observed.result.Completion.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("post-mapping race became retryable pre-admission refusal", observed.err)
	}
	if tag, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE sso_providers.login_transactions SET completed_at=clock_timestamp() WHERE start_command_id=$1`, "metadata-refresh-race-start-"+string(request.CommandID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("terminalize fixture-only race custody", err)
	}
}

func nativeMetadataRefreshRequest(t *testing.T, x providerEnableFixture, version uint64, document []byte) ssopg.ProviderSAMLMetadataRefreshRequest {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: string(x.proof.TenantID), OrganizationID: string(x.proof.OrganizationID), ProviderID: x.request.ProviderID,
		Protocol: "saml", Purpose: sso.SAMLIDPMetadataPurpose, ProviderVersion: version, Generation: version + 1,
		Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: x.config.KeyReference, IssuedAt: at, ExpiresAt: at.Add(time.Minute), MetadataSHA256: sha256.Sum256(document)}
	aad, err := binding.MetadataEncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := x.config.Envelope.Encrypt(x.f.ctx, envelope.EncryptRequest{Plaintext: document, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reference, err := sso.NewSAMLIDPMetadataReference(x.f.ctx, x.config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	return ssopg.ProviderSAMLMetadataRefreshRequest{CommandID: commandID(t), ProviderID: binding.ProviderID, ExpectedVersion: version, MetadataReference: reference}
}

func nativeMetadataRefreshProof(t *testing.T, x providerEnableFixture, version uint64) []byte {
	t.Helper()
	var wire []byte
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT enablement_proof FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, string(x.proof.TenantID), string(x.proof.OrganizationID), x.request.ProviderID).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": string(x.proof.TenantID), "organization": string(x.proof.OrganizationID), "provider": x.request.ProviderID, "protocol": "saml", "purpose": "enablement-proof", "version": strconv.FormatUint(version, 10)})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := x.config.Envelope.Decrypt(x.f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	return plain
}
