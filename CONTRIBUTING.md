# Contributing

Read [`AGENTS.md`](AGENTS.md) and the affected module's README first. An
ordinary fix stays in this repository; it does not require sibling checkouts
or changes in any other repository.

## Verification

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test -race`, the
glippy lint configured in `.glippy.toml` and govulncheck, for every module
(`.`, `domain-verification`, `oauth2`, `oidc`, `postgres`, `saml`). gosec runs
only for the modules listed in `GOSEC_MODULES`, currently none, while existing
findings are triaged. Tool versions are pinned in `tools/go.mod`, so the Go
toolchain is the only prerequisite. Run one step with `scripts/check.sh test`
(or `vet`, `lint`, `vuln`, `gosec`). No module promises a stable API yet, so
the API comparison (`API_BASE=<commit> scripts/check.sh api`) checks no
module. CI also runs a short fuzz smoke for the domain challenge and
domain-verification fuzz targets.

The `postgres` module's live integration tests carry the `integration` build
tag, which `scripts/check.sh` does not set: the previous CI never ran them and
some currently fail. They need `GOLIB_ORGANIZATION_TEST_POSTGRES_DSN` to name a
disposable loopback (`127.0.0.1`) PostgreSQL cluster with a superuser: they
create and drop their own databases and roles. Never point it at a shared or
production cluster. Start the cluster with durability off: it is disposable,
and WAL flush stalls on a busy machine can outlast the fixtures' 3-second
command budget, which surfaces as `context deadline exceeded` or
`unknown commit` during setup. For example:

```bash
docker run -d --name go-sso-integration -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=test -e POSTGRES_PASSWORD=test -e POSTGRES_DB=test \
  postgres:18.4-alpine -c fsync=off -c synchronous_commit=off -c full_page_writes=off
```

Run them from the `postgres` directory:

```bash
GOLIB_ORGANIZATION_TEST_POSTGRES_DSN='postgres://test:test@127.0.0.1:5432/test?sslmode=disable' \
go test -tags=integration -count=1 -timeout=30m ./...
```

In CI, start the workflow manually (workflow_dispatch) to run them in the
`postgres-integration` job against a PostgreSQL service container, which the
job switches to the same durability-off settings before the tests. The
Required check does not wait for that job.

The optional Valkey-backed tests skip unless `GOLIB_SSO_AUTHORIZATION_VALKEY_TEST_ADDR`
or the `SESSION_VALKEY_*` TLS fixture variables are set; CI does not set them.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Regenerate a module's baseline
after fixing findings, from its directory, with:

```bash
GOWORK=off go tool -modfile=../tools/go.mod glippy lint --config=../.glippy.toml --generate-baseline=.glippy-baseline.json ./...
```

Secret scanning runs gitleaks with `.gitleaks.toml`:

```bash
GOWORK=off go tool -modfile=tools/go.mod gitleaks git --config=.gitleaks.toml --redact --no-banner .
```

Reviewed false positives go in `.gitleaksignore` as exact finding
fingerprints.
