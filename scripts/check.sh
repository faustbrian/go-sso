#!/usr/bin/env bash
# Runs this repository's checks for every Go module in it. CI runs the same
# script, so a local run reproduces CI apart from service containers.
#
#   scripts/check.sh            vet, tests, lint, vulnerability and gosec scans
#   scripts/check.sh test       one step only: build, vet, test, lint, vuln or gosec
#   API_BASE=<commit> scripts/check.sh api
#                               fail on incompatible API changes since <commit>
#
# Modules are the tracked go.mod files outside tools/. build, vet and test run
# through a temporary go.work, so a nested module builds against the root
# module at this commit. lint, vuln, gosec and api check each module on its
# own, against the versions pinned in its go.mod. Tool versions come from
# tools/go.mod.
#
# Per-module settings ("all" means every module; "." is the root):
#   RACE_MODULES  modules whose tests run with -race
#   GOSEC_MODULES modules that must pass gosec
#   API_MODULES   modules whose exported API must stay compatible
#   TEST_TAGS     build tags for go vet and go test, e.g. "integration";
#                 the environment may set it for one run, as CI does to vet
#                 the integration build without running its tests
#   COVER_DIR     when set, the test step writes one statement-coverage
#                 profile per module there, for tools/cmd/covmerge
set -euo pipefail

RACE_MODULES=(all)
# The previous CI never ran gosec here and existing findings remain to be
# triaged, so no module must pass it yet.
GOSEC_MODULES=()
# No module promises a stable API yet (all are pre-v1 and experimental).
API_MODULES=()
# The postgres module's live PostgreSQL tests carry the integration tag and
# need an explicit disposable fixture (GOLIB_ORGANIZATION_TEST_POSTGRES_DSN),
# so ordinary runs leave them out; the workflow's postgres-integration shards,
# which Required waits for, run them.
TEST_TAGS="${TEST_TAGS:-}"
# false runs build, vet and test per module against its own go.mod, for repos
# whose modules pin versions that cannot share one workspace.
WORKSPACE=true

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# go tool -modfile cannot run in workspace mode, so tools see each module alone.
tool() { GOWORK=off go tool -modfile="$root/tools/go.mod" "$@"; }
selected() {
  local item="$1"; shift
  for entry in "$@"; do [[ "$entry" == all || "$entry" == "$item" ]] && return 0; done
  return 1
}

modules=()
while IFS= read -r file; do
  modules+=("$(dirname "$file")")
done < <(git ls-files -- '*go.mod' ':!:tools/go.mod' ':(exclude,glob)**/testdata/**' | sort)
(( ${#modules[@]} )) || { echo "no Go modules found" >&2; exit 1; }

work="$(mktemp -d)"
trap 'git worktree remove --force "$work/base" 2>/dev/null || true; rm -rf "$work"' EXIT
if [[ "$WORKSPACE" == true ]]; then
  export GOWORK="$work/go.work"
  go work init
  for module in "${modules[@]}"; do go work use "$module"; done
else
  export GOWORK=off
fi

steps=("${@:-vet test lint vuln gosec}")
read -r -a steps <<<"${steps[*]}"
tags=()
[[ -n "$TEST_TAGS" ]] && tags=(-tags="$TEST_TAGS")
# CI always runs the tests; locally, unchanged packages may come from the cache.
count=()
[[ -n "${CI:-}" ]] && count=(-count=1)

for module in "${modules[@]}"; do
  for step in "${steps[@]}"; do
    case "$step" in
      build)
        echo "== $module: go build"
        (cd "$module" && go build ${tags[@]+"${tags[@]}"} ./...) ;;
      vet)
        echo "== $module: go vet"
        (cd "$module" && go vet ${tags[@]+"${tags[@]}"} ./...) ;;
      test)
        race=()
        selected "$module" ${RACE_MODULES[@]+"${RACE_MODULES[@]}"} && race=(-race)
        cover=()
        [[ -n "${COVER_DIR:-}" ]] && mkdir -p "$COVER_DIR" && cover=(-covermode=atomic -coverprofile="$COVER_DIR/unit-${module//\//_}.out")
        echo "== $module: go test ${race[@]+"${race[@]}"}"
        (cd "$module" && go test ${tags[@]+"${tags[@]}"} ${race[@]+"${race[@]}"} ${cover[@]+"${cover[@]}"} ${count[@]+"${count[@]}"} ./...) ;;
      lint)
        echo "== $module: glippy"
        # glippy reads contract files relative to the module, so a module's
        # .glippy-contracts.toml is added to its copy of the config.
        config="$root/.glippy.toml"
        if [[ -f "$module/.glippy-contracts.toml" ]]; then
          config="$work/glippy-${module//\//_}.toml"
          awk '{ print } /^\[analysis\]$/ { print "contract-files = [\".glippy-contracts.toml\"]" }' "$root/.glippy.toml" >"$config"
        fi
        # glippy loads packages offline, so download the module's own
        # dependencies first.
        (cd "$module" && GOWORK=off go list -deps -test ./... >/dev/null && tool glippy lint --config="$config" --reporter=text --color=never ./...) ;;
      vuln)
        echo "== $module: govulncheck"
        (cd "$module" && tool govulncheck ./...) ;;
      gosec)
        selected "$module" ${GOSEC_MODULES[@]+"${GOSEC_MODULES[@]}"} || continue
        echo "== $module: gosec"
        # Pass the module's own package directories, so gosec does not wander
        # into nested modules or testdata. Every #nosec must name its rules and
        # give a reason.
        (
          cd "$module"
          packages=()
          while IFS= read -r dir; do packages+=("$dir"); done < <(GOWORK=off go list -f '{{.Dir}}' ./...)
          tool gosec -nosec-require-rules -nosec-require-justification -exclude-generated "${packages[@]}"
        ) ;;
      api)
        selected "$module" ${API_MODULES[@]+"${API_MODULES[@]}"} || continue
        : "${API_BASE:?set API_BASE to the commit to compare against}"
        [[ -d "$work/base" ]] || git worktree add --quiet --detach "$work/base" "$API_BASE"
        [[ -f "$work/base/$module/go.mod" ]] || { echo "== $module: new since $API_BASE, no API to compare"; continue; }
        echo "== $module: apidiff against $API_BASE"
        path="$(cd "$module" && GOWORK=off go list -m)"
        export_file="$work/api-${module//\//_}.export"
        (cd "$work/base/$module" && tool apidiff -m -w "$export_file" "$path")
        changes="$(cd "$module" && tool apidiff -m -incompatible "$export_file" "$path")"
        if [[ -n "$changes" ]]; then
          echo "$changes"
          echo "$module: incompatible API changes; title the pull request with \"!:\" for a planned major version" >&2
          exit 1
        fi ;;
      *)
        echo "unknown step: $step" >&2
        exit 2 ;;
    esac
  done
done
