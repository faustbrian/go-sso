#!/usr/bin/env bash
# Mutation-tests one module with gremlins and checks every surviving mutant
# against .mutation-dispositions.
#
#   scripts/mutation-ci.sh MODULE
#
# MODULE is a module directory such as oauth2, or . for the root module.
# gremlins runs every covered mutant of the module's packages;
# tools/cmd/mutgate then fails on any mutant
# that ended neither KILLED nor NOT VIABLE and has no current, reviewed
# disposition, on a NOT COVERED mutant outside an uncovered block that a
# .coverage-exclusions entry holds, on a failed run, and on a stale or
# expired disposition. The JSON report and gremlins' coverage profile are
# written to $MUTATION_OUT (default $RUNNER_TEMP/mutation or ./mutation).
set -euo pipefail

module="${1:?module directory required}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$root/$module/go.mod" ]] || { echo "$module is not a module directory" >&2; exit 2; }
out="${MUTATION_OUT:-${RUNNER_TEMP:-$root}/mutation}"
mkdir -p "$out"
name="${module//\//_}"
if [[ "$name" == . ]]; then name=root; fi
report="$out/$name.json"
coverage="$out/$name.cover.out"
export GOWORK=off
(cd "$root/tools" && go build -o "$out/mutgate" ./cmd/mutgate)
# A threshold or status failure is mutgate's to judge, so gremlins' own
# exit code only matters when it could not produce a report.
status=0
(cd "$root/$module" && go tool -modfile="$root/tools/go.mod" gremlins unleash --workers 1 -o "$report" --coverage-profile-out "$coverage" .) || status=$?
[[ -s "$report" && -s "$coverage" ]] || { echo "gremlins wrote no report or coverage profile (exit $status)" >&2; exit 1; }
"$out/mutgate" -root "$root" -module "$module" -dispositions "$root/.mutation-dispositions" -exclusions "$root/.coverage-exclusions" -coverage "$coverage" "$report"
