#!/usr/bin/env bash
# Runs one shard of every Go fuzz target in the repository for a bounded time.
#
# Usage: scripts/fuzz-ci.sh SHARD SHARDS
#
# Discovery finds each module's Fuzz targets in its test files; a target is
# assigned to a shard by the FNV-1a hash of "package.Target", so adding one
# target moves no other. Each package with a selected target is compiled once,
# then every selected target runs its seed corpus (f.Add and testdata/fuzz)
# and fuzzes for FUZZTIME. A crasher, a timeout or a shard that selects no
# target fails. New crasher files are copied to $FUZZ_OUT (default
# $RUNNER_TEMP/fuzz-crashers or ./fuzz-crashers) for upload, and a summary is
# appended to $GITHUB_STEP_SUMMARY when it is set.
#
# Environment:
#   FUZZTIME  fuzzing time per target (default 2s)
#   FUZZ_OUT  directory receiving crasher files
set -euo pipefail

shard="${1:?shard index required}"; count="${2:?shard count required}"
(( shard >= 0 && shard < count )) || { echo "shard must be in [0, $count)" >&2; exit 2; }
fuzztime="${FUZZTIME:-2s}"
fuzztags="${FUZZ_TAGS:-}"
tagflag=()
[[ -n "$fuzztags" ]] && tagflag=(-tags="$fuzztags")
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export GOWORK=off
out="${FUZZ_OUT:-${RUNNER_TEMP:-$root}/fuzz-crashers}"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fnv1a() {
  local text="$1" hash=2166136261 i
  for (( i = 0; i < ${#text}; i++ )); do
    printf -v code '%d' "'${text:i:1}"
    hash=$(( ((hash ^ code) * 16777619) & 0xffffffff ))
  done
  echo "$hash"
}

# Lines of "module<TAB>package-dir<TAB>import-path<TAB>Target". Discovery
# reads test files instead of compiling every package. A file with a build
# constraint is read only when it is a single tag listed in FUZZ_TAGS, the
# tags the binaries are built with; any other constrained file is skipped.
targets="$work/targets"
: >"$targets"
while IFS= read -r file; do
  module="$(dirname "$file")"
  (cd "$module" && go list -f '{{.Dir}}{{"\t"}}{{.ImportPath}}' ./...) >"$work/paths"
  while IFS= read -r test; do
    constraint="$(sed -nE 's#^//go:build[[:space:]]+(.*)$#\1#p' "$test" | head -n 1)"
    if [[ -n "$constraint" ]]; then
      [[ "$constraint" =~ ^[A-Za-z0-9_]+$ && " $fuzztags " == *" $constraint "* ]] || continue
    fi
    dir="$(cd "$(dirname "$test")" && pwd)"
    path="$(awk -F'\t' -v d="$dir" '$1 == d { print $2; exit }' "$work/paths")"
    [[ -n "$path" ]] || continue
    while IFS= read -r name; do
      printf '%s\t%s\t%s\t%s\n' "$module" "$dir" "$path" "$name" >>"$targets"
    done < <(sed -nE 's/^func (Fuzz[A-Za-z0-9_]*)\([A-Za-z0-9_]+ \*testing\.F\).*/\1/p' "$test")
  done < <(git ls-files -- "$module/**_test.go" "$module/*_test.go" | sort -u)
done < <(git ls-files -- '*go.mod' ':!:tools/go.mod' ':(exclude,glob)**/testdata/**' | sort)
sort -u -o "$targets" "$targets"

total=$(wc -l <"$targets" | tr -d ' ')
selected="$work/selected"
: >"$selected"
while IFS=$'\t' read -r module dir path name; do
  (( $(fnv1a "$path.$name") % count == shard )) && printf '%s\t%s\t%s\t%s\n' "$module" "$dir" "$path" "$name" >>"$selected"
done <"$targets"
picked=$(wc -l <"$selected" | tr -d ' ')
echo "shard $shard of $count: $picked of $total fuzz targets, $fuzztime each"
(( picked > 0 )) || { echo "shard $shard of $count selects none of $total fuzz targets" >&2; exit 1; }

failed=0
report="$work/report"
: >"$report"
built="" broken=""
while IFS=$'\t' read -r module dir path name; do
  slug="$(printf '%s' "$path" | tr '/.' '__')"
  binary="$work/$slug.test"
  [[ "$broken" == *"|$path|"* ]] && continue
  if [[ "$built" != *"|$path|"* ]]; then
    # -fuzz instruments the binary for coverage-guided fuzzing; without it
    # every target would fuzz blind.
    if ! (cd "$dir" && go test -c -fuzz=. ${tagflag[@]+"${tagflag[@]}"} -o "$binary" .); then
      echo "| $path | (package) | build failed |" >>"$report"
      broken="$broken|$path|" failed=1
      continue
    fi
    built="$built|$path|"
  fi
  before="$work/before"
  find "$dir/testdata/fuzz/$name" -type f 2>/dev/null | sort >"$before" || true
  if (cd "$dir" && "$binary" -test.run='^$' -test.fuzz="^$name\$" -test.fuzztime="$fuzztime" -test.fuzzcachedir="$work/fuzzcache/$slug" -test.timeout=120s >"$work/log" 2>&1); then
    continue
  fi
  failed=1
  echo "::error::fuzz target $path.$name failed"
  tail -n 40 "$work/log"
  while IFS= read -r crasher; do
    [[ -n "$crasher" ]] || continue
    grep -qxF "$crasher" "$before" && continue
    mkdir -p "$out/$path/$name"
    cp "$crasher" "$out/$path/$name/"
    rel="${dir#"$root/"}"; rel="${rel#"$module/"}"
    [[ "$dir" == "$root/$module" || "$dir" == "$root" ]] && rel="."
    [[ "$rel" == "." ]] || rel="./$rel"
    echo "| $path | $name | crasher $(basename "$crasher"): cd $module && go test ${tagflag[*]-} -run='$name/$(basename "$crasher")' $rel |" >>"$report"
  done < <(find "$dir/testdata/fuzz/$name" -type f 2>/dev/null | sort)
  grep -q "| $name |" "$report" || echo "| $path | $name | failed without a new crasher (timeout) |" >>"$report"
done <"$selected"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Fuzz shard $shard of $count"
    echo "$picked of $total targets, $fuzztime each."
    if [[ -s "$report" ]]; then
      echo
      echo "| Package | Target | Result |"
      echo "|---|---|---|"
      cat "$report"
    fi
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit "$failed"
