#!/usr/bin/env bash
# Runs one shard of the postgres module's integration tests against the
# loopback fixtures the workflow provides.
#
#   scripts/postgres-integration-shard.sh SHARD COUNT
#
# Each top-level test belongs to the shard given by the FNV-1a hash of its
# name, as in go-identity's reference CI. Discovery fails closed: a failed or
# empty listing is an error, never zero tests.
set -euo pipefail

shard="${1:?shard index required}"; count="${2:?shard count required}"
(( shard >= 0 && shard < count )) || { echo "shard must be in [0, $count)" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/postgres-integration.XXXXXX")"
trap 'rm -rf "$work"' EXIT

cd "$root/postgres"
go test -tags=integration -list '.*' . >"$work/list.out"
grep -E '^(Test|Example|Fuzz)' "$work/list.out" | sort -u >"$work/tests" || true
total=$(( $(wc -l <"$work/tests") ))
(( total > 0 )) || { echo "test discovery found no tests" >&2; exit 1; }
selected=()
while read -r name; do
  hash=2166136261
  for (( i = 0; i < ${#name}; i++ )); do
    printf -v code '%d' "'${name:i:1}"
    hash=$(( ((hash ^ code) * 16777619) & 0xffffffff ))
  done
  (( hash % count == shard )) && selected+=("$name")
done <"$work/tests"
(( ${#selected[@]} > 0 )) || { echo "shard $shard of $count selects none of $total tests" >&2; exit 1; }
echo "shard $shard of $count: ${#selected[@]} of $total tests"
pattern="^($(IFS='|'; echo "${selected[*]}"))\$"
go test -tags=integration -count=1 -timeout=30m -run "$pattern" .
