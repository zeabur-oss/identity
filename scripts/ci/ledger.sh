#!/usr/bin/env bash
# Fails when docs/internal/conformance.md names a test that does not exist. A name counts when it
# stands in backticks in a column called "Test" or "Tests".
set -euo pipefail
cd "$(dirname "$0")/../.."

page=docs/internal/conformance.md

# One "line name" per test: `crate: module::tests::a, b` and `file.rs: a` give a and b.
names=$(awk -F'|' '
  !/^\|/ { column = 0; next }
  !column {
    for (i = 2; i < NF; i++) if ($i ~ /^ *Tests? *$/) column = i
    next
  }
  {
    rest = $column
    while (match(rest, /`[^`]*`/)) {
      count = split(substr(rest, RSTART + 1, RLENGTH - 2), parts, /, */)
      rest = substr(rest, RSTART + RLENGTH)
      for (i = 1; i <= count; i++) {
        sub(/^.*[: ]/, "", parts[i])
        if (parts[i] ~ /^[a-z0-9]+(_[a-z0-9]+)+$/) print NR, parts[i]
      }
    }
  }' "$page")

if [[ -z $names ]]; then
  echo "ledger.sh: no test names found in $page" >&2
  exit 1
fi

known=$(rg --no-filename --only-matching --replace '$1' 'fn (\w+)' crates --glob '*.rs' | sort -u)
failures=0
while read -r line name; do
  if ! grep -qxF "$name" <<<"$known"; then
    echo "$page:$line: no test is called $name" >&2
    failures=$((failures + 1))
  fi
done <<<"$names"

echo "ledger.sh: $(wc -l <<<"$names" | tr -d ' ') test names, $failures missing"
((failures == 0))
