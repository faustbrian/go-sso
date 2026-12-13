//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// This cost-only fixture uses the real installed owner schemas, function and
// trigger profiles. Synthetic envelopes are not accepted provider credentials.
// The separate native adoption journey proves authenticated Work/commit/replay;
// this witness measures its exact SQL constants and fixed Work wire types.
func TestNativeProviderRoleSourceAdoptionQueryScale(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	conn := samlSubjectQueryDatabase(t, ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error("rollback source-adoption query fixture", err)
		}
	})
	for _, source := range []migrations.Source{
		kernel.MigrationSource{}, organizationpg.MigrationSource{Version: 300},
		organizationpg.DynamicRoleMigrationSource{Version: 301},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 302},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 303},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 304, ValidationVersion: 305},
		ProviderMigrationSource{Version: 320}, ProviderUpdateMigrationSource{Version: 321},
		ProviderEnableMigrationSource{Version: 323},
		ProviderDeletionMigrationSource{Version: 410, ValidationVersion: 411},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load source-adoption owner schema", err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install source-adoption owner schema", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='20s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT CASE WHEN n=0 THEN 'adoption-hot' ELSE 'adoption-cold-'||n::text END,
 'adoption-org','adoption-org','Synthetic query organization','active',1,1,1
 FROM generate_series(0,100) n`); err != nil || tag.RowsAffected() != 101 {
		t.Fatal("seed actual organization foreign keys", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT CASE WHEN n<=40000 THEN 'adoption-hot' ELSE 'adoption-cold-'||(1+(n-40001)%100)::text END,
 'adoption-inventory-org-'||n::text,'adoption-inventory-'||n::text,
 'Synthetic owner inventory organization','active',1,1,1
 FROM generate_series(1,50000) n`); err != nil || tag.RowsAffected() != 50000 {
		t.Fatal("seed dense organization owner inventory for the real projector FK lookup", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,
 enabled,enablement_proof,enablement_credential_generation)
 SELECT CASE WHEN n<=80000 THEN 'adoption-hot' ELSE 'adoption-cold-'||(1+(n-80001)%100)::text END,
 'adoption-org','adoption-provider-'||n::text,sha256(convert_to('adoption-issuer-'||n::text,'UTF8')),
 decode(repeat('01',2048),'hex'),1,1,CASE WHEN n%2=0 THEN 3 ELSE 1 END,
 CASE WHEN n%2=0 THEN decode(repeat('02',2048),'hex') END,CASE WHEN n%2=0 THEN 2 END,
 n%7<>0,CASE WHEN n%7<>0 THEN decode('03','hex') END,CASE WHEN n%7<>0 THEN 1 END
 FROM generate_series(1,100000) n`); err != nil || tag.RowsAffected() != 100000 {
		t.Fatal("seed skewed provider rows before optional source adoption", err)
	}
	for _, source := range []migrations.Source{
		ProviderRoleSourceMigrationSource{Version: 412},
		ProviderDeletionRoleProjectionMigrationSource{Version: 413},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install selected source projection after populated providers", err)
			}
		}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO organization.provider_role_sources
 (tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT tenant_id,organization_id,provider_id,metadata_version,
 COALESCE(metadata_mapping_version,mapping_version),enabled FROM sso_providers.providers
 WHERE provider_id NOT IN ('adoption-provider-80000','adoption-provider-79999','adoption-provider-100000')`); err != nil || tag.RowsAffected() != 99997 {
		t.Fatal("seed dense/foreign existing sources with three genuinely absent adoption targets", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE organization.organizations;
 ANALYZE organization.provider_role_sources; ANALYZE organization.provider_role_grants;
 ANALYZE sso_providers.providers`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit representative source-adoption fixture", err)
	}
	tx, err = conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	var server string
	var providers, hot, nullable, sources, organizations, hotOrganizations int
	var columns, indexes []byte
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='adoption-hot'),count(*) FILTER(WHERE metadata_mapping_version IS NULL),
 (SELECT count(*) FROM organization.provider_role_sources),
 (SELECT count(*) FROM organization.organizations),
 (SELECT count(*) FROM organization.organizations WHERE tenant_id='adoption-hot'),
 (SELECT jsonb_agg(jsonb_build_object('schema',n.nspname,'table',c.relname,'column',a.attname,
 'type',format_type(a.atttypid,a.atttypmod),'nullable',NOT a.attnotnull) ORDER BY n.nspname,c.relname,a.attnum)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE (n.nspname,c.relname) IN (('sso_providers','providers'),('organization','provider_role_sources'),('organization','organizations'))
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(jsonb_build_object('schema',n.nspname,'table',c.relname,'definition',pg_get_indexdef(i.indexrelid),
 'usable',i.indisvalid AND i.indisready) ORDER BY n.nspname,c.relname,i.indexrelid)
 FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE (n.nspname,c.relname) IN (('sso_providers','providers'),('organization','provider_role_sources'),('organization','organizations')))
 FROM sso_providers.providers`).Scan(&server, &providers, &hot, &nullable, &sources, &organizations, &hotOrganizations, &columns, &indexes); err != nil || providers != 100000 || hot != 80000 || nullable != 50000 || sources != 99997 || organizations != 50101 || hotOrganizations != 40001 {
		t.Fatal("observe representative source-adoption schema/distribution", err)
	}
	t.Logf("PostgreSQL=%s providers=%d hot-organization=%d foreign=100 tenants x 200 providers; nullable-v1 mapping=%d, v3 mapping=2, source rows=%d, organizations=%d hot-tenant organizations=%d foreign=100 tenants x 101 organizations; synthetic 2048-byte legacy/successor envelopes; actual-types=%s usable-indexes=%s; real owner triggers/FKs, refreshed statistics, unforced planner, warmed isolated fixture, no competing load", server, providers, hot, nullable, sources, organizations, hotOrganizations, columns, indexes)

	var function string
	if err := tx.QueryRow(ctx, `SELECT pg_get_functiondef('organization.project_provider_role_source(text,text,text,numeric,numeric,boolean)'::regprocedure)`).Scan(&function); err != nil {
		t.Fatal("read the actual installed projector body", err)
	}
	start := strings.Index(function, "INSERT INTO organization.provider_role_sources AS prior")
	if start < 0 {
		t.Fatal("installed projector no longer has the measured owner INSERT")
	}
	end := strings.Index(function[start:], ";")
	if end < 0 {
		t.Fatal("installed projector INSERT terminator is missing")
	}
	inner := function[start : start+end]
	const variables = "VALUES (tenant,org,provider,source_generation,source_mapping,eligible)"
	if strings.Count(inner, variables) != 1 {
		t.Fatal("installed projector variable binding changed; update the witness from its owner")
	}
	inner = strings.Replace(inner, variables, "VALUES ($1::text,$2::text,$3::text,$4::numeric,$5::numeric,$6::boolean)", 1)
	const foreignKey = `SELECT 1 FROM ONLY organization.organizations x
 WHERE tenant_id=$1::text AND organization_id=$2::text FOR KEY SHARE OF x`

	measureSourceAdoptionPoint(t, ctx, tx, "installed-guard", providerRoleSourceAdoptionGuardSQL, nil, true, 1, "", false)
	for _, scope := range []struct {
		name, tenant, provider string
		version, mapping       uint64
	}{
		{"dense", "adoption-hot", "adoption-provider-80000", 3, 2},
		{"sparse", "adoption-cold-100", "adoption-provider-100000", 3, 2},
		{"nullable-legacy", "adoption-hot", "adoption-provider-79999", 1, 1},
	} {
		version, mapping := providerRoleSourceAdoptionVersions(ProviderRoleSourceAdoptionRequest{ExpectedVersion: scope.version, MappingVersion: scope.mapping})
		args := []any{scope.tenant, "adoption-org", scope.provider, version, mapping}
		measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/provider", providerRoleSourceAdoptionProviderSQL, args, true, 1, "providers_pkey", false)
		measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/source-absent", providerRoleSourceAdoptionSourceSQL, args[:3], true, 0, "provider_role_sources_pkey", false)
		for _, miss := range []struct {
			name  string
			index int
			value string
		}{{"tenant-miss", 0, "adoption-absent"}, {"organization-miss", 1, "adoption-absent"}, {"provider-miss", 2, "adoption-absent"}, {"version-miss", 3, "2"}, {"mapping-miss", 4, "7"}} {
			mismatch := slices.Clone(args)
			mismatch[miss.index] = miss.value
			measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/"+miss.name, providerRoleSourceAdoptionProviderSQL, mismatch, true, 0, "providers_pkey", false)
		}
		measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/projector", providerRoleSourceAdoptionProjectSQL, args, true, 1, "", false)
		numeric := func(value uint64) pgtype.Numeric {
			return pgtype.Numeric{Int: new(big.Int).SetUint64(value), Valid: true}
		}
		innerArgs := []any{scope.tenant, "adoption-org", scope.provider, numeric(scope.version), numeric(scope.mapping), true}
		measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/projector-owner-insert", inner, innerArgs, false, 1, "provider_role_sources_pkey", true)
		measureSourceAdoptionPoint(t, ctx, tx, scope.name+"/projector-owner-fk", foreignKey, args[:2], false, 1, "organizations_pkey", false)
	}
	measureSourceAdoptionPoint(t, ctx, tx, "source-existing", providerRoleSourceAdoptionSourceSQL, []any{"adoption-hot", "adoption-org", "adoption-provider-79998"}, true, 1, "provider_role_sources_pkey", false)
	measureSourceAdoptionPoint(t, ctx, tx, "source-foreign-existing", providerRoleSourceAdoptionSourceSQL, []any{"adoption-cold-2", "adoption-org", "adoption-provider-80002"}, true, 1, "provider_role_sources_pkey", false)
	measureSourceAdoptionPoint(t, ctx, tx, "provider-disabled", providerRoleSourceAdoptionProviderSQL, []any{"adoption-hot", "adoption-org", "adoption-provider-79996", "3", "2"}, true, 0, "providers_pkey", false)
	var retained int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM organization.provider_role_sources`).Scan(&retained); err != nil || retained != sources {
		t.Fatal("rollback-only query samples retained a new source", retained, err)
	}
	t.Log("No predecessor exists for this new adoption operation. Point-read, selected-history guard and absent-source projector costs are incremental; ordinary existing-source updates are not an adoption path. Nested owner INSERT/PK-conflict arbitration and organization FK read are measured separately because the outer function Result hides their plans. Timings exclude setup, EXPLAIN, rollback, pool acquisition, authentication, key/counter/audit/outbox, coordinator and commit; no contention or production-latency claim.")
}

type sourceAdoptionPointPlan struct {
	Node      string                    `json:"Node Type"`
	Relation  string                    `json:"Relation Name"`
	Index     string                    `json:"Index Name"`
	Condition string                    `json:"Index Cond"`
	Recheck   string                    `json:"Recheck Cond"`
	Rows      float64                   `json:"Actual Rows"`
	Loops     float64                   `json:"Actual Loops"`
	Filtered  float64                   `json:"Rows Removed by Filter"`
	Rechecked float64                   `json:"Rows Removed by Index Recheck"`
	HeapFetch float64                   `json:"Heap Fetches"`
	ExactHeap int                       `json:"Exact Heap Blocks"`
	LossyHeap int                       `json:"Lossy Heap Blocks"`
	Hit       int                       `json:"Shared Hit Blocks"`
	Read      int                       `json:"Shared Read Blocks"`
	TempRead  int                       `json:"Temp Read Blocks"`
	TempWrite int                       `json:"Temp Written Blocks"`
	Arbiters  []string                  `json:"Conflict Arbiter Indexes"`
	Inserted  int                       `json:"Tuples Inserted"`
	Conflicts int                       `json:"Conflicting Tuples"`
	Children  []sourceAdoptionPointPlan `json:"Plans"`
}

func measureSourceAdoptionPoint(t *testing.T, ctx context.Context, tx pgx.Tx, name, statement string, args []any, work bool, want int64, index string, insert bool) {
	t.Helper()
	types := make([]string, len(args))
	var values [][]byte
	var oids []uint32
	var formats []int16
	if work {
		codecs := pgtype.NewMap()
		for i, arg := range args {
			if _, ok := arg.(string); !ok {
				t.Fatalf("native source-adoption Work selector is not a string: %T", arg)
			}
			types[i] = fmt.Sprintf("%T", arg)
			encoded, err := codecs.Encode(pgtype.TextOID, pgtype.BinaryFormatCode, arg, nil)
			if err != nil {
				t.Fatal(err)
			}
			values, oids, formats = append(values, encoded), append(oids, pgtype.TextOID), append(formats, pgtype.BinaryFormatCode)
		}
	} else {
		description, err := tx.Conn().Prepare(ctx, "", statement)
		if err != nil {
			t.Fatal("describe owner SPI statement", name, err)
		}
		var builder pgx.ExtendedQueryBuilder
		if err := builder.Build(tx.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode owner SPI types", name, err)
		}
		values, oids, formats = builder.ParamValues, description.ParamOIDs, builder.ParamFormats
		for i, arg := range args {
			types[i] = fmt.Sprintf("%T", arg)
			wantOID := uint32(pgtype.TextOID)
			if _, numeric := arg.(pgtype.Numeric); numeric {
				wantOID = pgtype.NumericOID
			}
			if _, boolean := arg.(bool); boolean {
				wantOID = pgtype.BoolOID
			}
			if oids[i] != wantOID {
				t.Fatal("owner projector SPI binding profile changed", name, oids)
			}
		}
	}
	query := func(sql string) *pgconn.Result {
		result := tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Read()
		if result.Err != nil {
			t.Fatal("execute measured source-adoption statement", name, result.Err)
		}
		return result
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT source_adoption_point"); err != nil {
		t.Fatal(err)
	}
	result := query("EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + statement)
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatal("invalid source-adoption JSON plan", name)
	}
	wire := result.Rows[0][0]
	var plans []struct {
		Plan sourceAdoptionPointPlan `json:"Plan"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode source-adoption plan", name, err)
	}
	// Retain the actual safe synthetic-fixture plan even when a bounded-work or
	// access-path assertion rejects it; do not infer a replacement path first.
	t.Logf("query=%s SQL=%s Go-types=%v actual-parameter-OIDs=%v formats=%v native-Work=%t plan=%s", name, statement, types, oids, formats, work, wire)
	foundIndex := index == ""
	var inspect func(sourceAdoptionPointPlan)
	inspect = func(plan sourceAdoptionPointPlan) {
		rowBound, bufferBound := float64(1), 256
		if statement == providerRoleSourceAdoptionGuardSQL {
			// Catalog cardinality is separate from application row volume. The
			// guard checks fixed table/trigger identities, not provider history.
			rowBound, bufferBound = 2048, 1024
		}
		if plan.Rows*plan.Loops > rowBound || plan.Filtered*plan.Loops > rowBound || plan.Rechecked*plan.Loops > rowBound || plan.Hit+plan.Read > bufferBound || plan.TempRead != 0 || plan.TempWrite != 0 || plan.LossyHeap != 0 {
			t.Fatal("source-adoption query exceeded bounded row/buffer work", name, plan)
		}
		// The dense organization fixture selected an exact, non-lossy bitmap
		// heap lookup over its primary-key child. The heap node has no index
		// name of its own; require the full scoped child and one candidate.
		boundedFKBitmap := false
		if index == "organizations_pkey" && strings.HasSuffix(name, "/projector-owner-fk") &&
			plan.Relation == "organizations" && plan.Node == "Bitmap Heap Scan" && len(plan.Children) == 1 {
			child := plan.Children[0]
			exactKey := fmt.Sprintf("(((tenant_id)::text = '%s'::text) AND ((organization_id)::text = '%s'::text))", args[0], args[1])
			boundedFKBitmap = plan.Recheck == exactKey && plan.Rows == 1 && plan.Loops == 1 && plan.Filtered == 0 && plan.Rechecked == 0 &&
				plan.ExactHeap == 1 && plan.LossyHeap == 0 && plan.Hit+plan.Read <= 8 &&
				child.Node == "Bitmap Index Scan" && child.Index == "organizations_pkey" && child.Condition == exactKey &&
				child.Rows == 1 && child.Loops == 1 && child.Filtered == 0 && child.Rechecked == 0 && child.Hit+child.Read <= 8
		}
		if plan.Relation != "" && statement != providerRoleSourceAdoptionGuardSQL && strings.Contains(plan.Node, "Scan") && plan.Index == "" && !boundedFKBitmap {
			t.Fatal("source-adoption point lookup lost indexed access", name, plan)
		}
		if plan.Index == index && strings.Contains(plan.Condition, "tenant_id") && strings.Contains(plan.Condition, "organization_id") {
			if index == "organizations_pkey" || strings.Contains(plan.Condition, "provider_id") {
				foundIndex = true
			}
		}
		// PostgreSQL 18.7 proved this absent tenant/organization prefix empty
		// through the issuer unique index in three buffers, without examining a
		// provider candidate. Matching scopes still require the full provider PK.
		emptyOrganization := statement == providerRoleSourceAdoptionProviderSQL && want == 0 &&
			strings.HasSuffix(name, "/organization-miss") && args[1] == "adoption-absent" &&
			plan.Relation == "providers" && plan.Node == "Index Scan" &&
			plan.Index == "providers_tenant_id_organization_id_issuer_digest_key" &&
			plan.Condition == fmt.Sprintf("((tenant_id = '%s'::text) AND (organization_id = 'adoption-absent'::text))", args[0]) &&
			plan.Rows == 0 && plan.Loops == 1 && plan.Filtered == 0 && plan.Rechecked == 0 && plan.HeapFetch == 0 &&
			plan.Hit+plan.Read <= 8
		if emptyOrganization {
			foundIndex = true
		}
		if insert && slices.Contains(plan.Arbiters, index) && plan.Inserted == 1 && plan.Conflicts == 0 {
			foundIndex = true
		}
		for _, child := range plan.Children {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if !foundIndex {
		t.Fatal("source-adoption statement lost its full exact-key index or INSERT arbiter", name, index)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT source_adoption_point"); err != nil {
		t.Fatal(err)
	}
	elapsed := make([]time.Duration, 0, 5)
	for sample := range 6 {
		started := time.Now()
		result := query(statement)
		took := time.Since(started)
		if result.CommandTag.RowsAffected() != want {
			t.Fatal("source-adoption statement changed cardinality", name, result.CommandTag.RowsAffected(), want)
		}
		if statement == providerRoleSourceAdoptionGuardSQL && (len(result.Rows) != 1 || string(result.Rows[0][0]) != "t") {
			t.Fatal("selected native source-adoption history was not available")
		}
		if statement == providerRoleSourceAdoptionProjectSQL || insert {
			var exact bool
			if err := tx.QueryRow(ctx, `SELECT generation=$4::numeric AND mapping_version=$5::numeric AND active AND deletion_cascade_id IS NULL
 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args[:5]...).Scan(&exact); err != nil || !exact {
				t.Fatal("measured owner projector did not create its one exact source", name, err)
			}
		}
		if sample > 0 {
			elapsed = append(elapsed, took)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT source_adoption_point"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT source_adoption_point"); err != nil {
		t.Fatal(err)
	}
	slices.Sort(elapsed)
	t.Logf("query=%s result-cardinality=%d five warm client executions after one warmup min=%s median=%s max=%s; statement/lock timeout=1s; no predecessor; excludes EXPLAIN/setup/rollback/pool/coordinator/commit", name, want, elapsed[0], elapsed[2], elapsed[4])
}
