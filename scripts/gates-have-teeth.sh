#!/usr/bin/env bash
# Each gate is shown its own fault and required to fail on it, then shown a
# non-fault and required not to (CLAUDE.md invariant 15). A gate that cannot go
# red is a green badge over nothing, and eight of them in this estate could
# not, once.
#
# Needs a clean tree: it edits tracked files and restores with `git checkout`,
# and cannot tell your edits from its own.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || {
  echo "this script mutates tracked files, so it needs a clean tree." >&2
  echo "commit first." >&2
  exit 2
}
cases=0

# fault: replace exactly one occurrence of an anchor in one file, run the
# gate, restore, and require the expected outcome. Exactly one, so an anchor
# that matches nothing or matches by accident aborts the case instead of
# reporting teeth it did not test.
fault() { # name file from to expect(fail|pass) gate [args]
  local name="$1" file="$2" from="$3" to="$4" expect="$5"
  shift 5
  python3 - "$file" "$from" "$to" <<'PY'
import io, sys
p, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
s = io.open(p, encoding="utf-8").read()
assert s.count(a) == 1, f"anchor x{s.count(a)} in {p}"
io.open(p, "w", encoding="utf-8").write(s.replace(a, b))
PY
  if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
  git checkout -- . >/dev/null 2>&1
  cases=$((cases + 1))
  if [ "$got" != "$expect" ]; then
    echo "TOOTHLESS: $name -> $got, wanted $expect" >&2
    exit 1
  fi
  printf "ok  %-60s (%s)\n" "$name" "$expect"
}

# fault_all: every occurrence, at least one, for a fault whose honest shape is
# "every one of these is gone".
fault_all() { # name file from to expect gate [args]
  local name="$1" file="$2" from="$3" to="$4" expect="$5"
  shift 5
  python3 - "$file" "$from" "$to" <<'PY'
import io, sys
p, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
s = io.open(p, encoding="utf-8").read()
assert s.count(a) >= 1, f"anchor absent in {p}"
io.open(p, "w", encoding="utf-8").write(s.replace(a, b))
PY
  if "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
  git checkout -- . >/dev/null 2>&1
  cases=$((cases + 1))
  if [ "$got" != "$expect" ]; then
    echo "TOOTHLESS: $name -> $got, wanted $expect" >&2
    exit 1
  fi
  printf "ok  %-60s (%s)\n" "$name" "$expect"
}

# --- features-are-bound ---------------------------------------------------
fault "features: a scenario names a test that does not exist" \
  features/scaffold.feature '# @test:TestTheVersionIsPrintedAndExitsZero' '# @test:TestNoSuchTestAnywhere' \
  fail ./scripts/features-are-bound.sh
fault "features: a scenario loses its binding" \
  features/scaffold.feature '  # @test:TestTheVersionIsPrintedAndExitsZero' '  # (unbound)' \
  fail ./scripts/features-are-bound.sh
fault "features: a scenario's wording changes, binding kept" \
  features/scaffold.feature 'Scenario: The binary says which build it is' 'Scenario: The binary says which build it was built as' \
  pass ./scripts/features-are-bound.sh

# --- readme-numbers -------------------------------------------------------
fault "readme numbers: the badge drifts from the suite" \
  README.md 'tests-' 'tests-99999-' \
  fail ./scripts/readme-numbers.sh
# The anchor is read from README.md rather than pinned here: the number in it
# is exactly what this repository's own tests keep changing.
prose_anchor=$(grep -oE '^[0-9]+ tests\. Tier T3:' README.md | head -1 || true)
[ -n "$prose_anchor" ] || {
  echo "UNJUDGEABLE: readme numbers: no '<N> tests. Tier T3:' line in README.md; this case measured nothing" >&2
  exit 1
}
fault "readme numbers: the prose count drifts from the suite" \
  README.md "$prose_anchor" '999 tests. Tier T3:' \
  fail ./scripts/readme-numbers.sh

# --- base-images-pinned-by-digest -----------------------------------------
# The golang digest is read from the Dockerfile, not written here, so a base
# image bump does not leave this anchor absent and the case BROKEN.
GOLANG_PIN=$(grep -m1 -o 'golang@sha256:[0-9a-f]*' Dockerfile)
[ -n "$GOLANG_PIN" ] || { echo "gates-have-teeth: Dockerfile has no golang digest pin, measured nothing" >&2; exit 3; }
fault "base images: a FROM falls back to a moving tag" \
  Dockerfile "$GOLANG_PIN" 'golang:1.27' \
  fail ./scripts/base-images-pinned-by-digest.sh
fault_all "base images: every FROM line is gone" \
  Dockerfile 'FROM ' '# was FROM ' \
  fail ./scripts/base-images-pinned-by-digest.sh
fault "base images: an unrelated label changes" \
  Dockerfile 'org.opencontainers.image.title="keyryx"' 'org.opencontainers.image.title="keyryx" ' \
  pass ./scripts/base-images-pinned-by-digest.sh

# --- dependencies-are-argued ----------------------------------------------
# The toolchain line is read from go.mod, not written here, so a toolchain bump
# does not turn these anchors into a fault that is never applied.
TC=$(grep -m1 '^toolchain ' go.mod)
[ -n "$TC" ] || { echo "gates-have-teeth: go.mod has no toolchain line, measured nothing" >&2; exit 3; }
fault "dependencies: a require line nobody argued" \
  go.mod "$TC" "$TC"$'\n\nrequire example.com/unargued v1.0.0' \
  fail ./scripts/dependencies-are-argued.sh
fault "dependencies: a require block nobody argued" \
  go.mod "$TC" "$TC"$'\n\nrequire (\n\texample.com/unargued v1.0.0 // indirect\n)' \
  fail ./scripts/dependencies-are-argued.sh
fault "dependencies: go.mod names no module" \
  go.mod 'module github.com/TAIPANBOX/keyryx' 'modul github.com/TAIPANBOX/keyryx' \
  fail ./scripts/dependencies-are-argued.sh
fault "dependencies: a comment in go.mod, nothing required" \
  go.mod "$TC" "$TC"$'\n\n// a comment, no dependency' \
  pass ./scripts/dependencies-are-argued.sh

# --- no-owner-quotes ------------------------------------------------------
# The owner's first name is assembled, never written here, so this file is not
# itself a finding of the gate it tests.
owner_first="Y""urii"
owner_marker="@$(printf '%s' "$owner_first" | tr '[:upper:]' '[:lower:]')"
fault "owner quotes: the old provenance marker" \
  README.md '## Licence' "## Licence $owner_marker 2026-10-18" \
  fail ./scripts/no-owner-quotes.sh
fault "owner quotes: the owner named as the one who decided" \
  README.md '## Licence' "## Licence ($owner_first decided this)" \
  fail ./scripts/no-owner-quotes.sh
fault "owner quotes: Ukrainian prose in a doc" \
  README.md '## Licence' "## Licence $(printf '\xd0\xbb\xd1\x96\xd1\x86\xd0\xb5\xd0\xbd\xd0\xb7\xd1\x96\xd1\x8f')" \
  fail ./scripts/no-owner-quotes.sh
fault "owner quotes: the owner as copyright holder" \
  README.md '## Licence' "## Licence (copyright $owner_first)" \
  pass ./scripts/no-owner-quotes.sh

# --- no-long-dashes -------------------------------------------------------
long_dash="$(printf '\xe2\x80\x94')"
fault "long dashes: one in the README" \
  README.md '## Licence' "## Licence $long_dash" \
  fail ./scripts/no-long-dashes.sh
fault "long dashes: one in a Go comment" \
  cmd/keyryx/main.go '// version is overridden' "// version $long_dash is overridden" \
  fail ./scripts/no-long-dashes.sh
fault "long dashes: a short hyphen is not one" \
  README.md '## Licence' '## Licence - and a hyphen' \
  pass ./scripts/no-long-dashes.sh

# --- private-keys-stay-in-the-store --------------------------------------
fault "private keys: a handler grows a reference to a private key" \
  internal/api/api.go 'type ctxKey struct{}' $'type ctxKey struct{}\n\nvar _ *ecdsa.PrivateKey' \
  fail ./scripts/private-keys-stay-in-the-store.sh
fault_all "private keys: the store handles none, so nothing is measured" \
  internal/keystore/keystore.go 'Key' 'Kee' \
  fail ./scripts/private-keys-stay-in-the-store.sh
fault "private keys: a comment outside the store names one" \
  internal/api/api.go 'type ctxKey struct{}' 'type ctxKey struct{} // never an ecdsa.PrivateKey' \
  pass ./scripts/private-keys-stay-in-the-store.sh

# --- compat-surface ------------------------------------------------------
fault "compat: a frozen route leaves the code" \
  internal/api/api.go '{"GET", "/v1/state", "public"}' '{"GET", "/v1/states", "public"}' \
  fail ./scripts/compat-surface.sh
fault "compat: COMPATIBILITY.md drifts from the manifest" \
  COMPATIBILITY.md '## Frozen' '## Frozen (edited by hand)' \
  fail ./scripts/compat-surface.sh
fault "compat: the manifest freezes nothing" \
  compat/1.0.json '"frozen": {' '"frozen_removed": {' \
  fail ./scripts/compat-surface.sh
fault "compat: a frozen admin route leaves the code" \
  internal/api/api.go '{"POST", "/v1/kids/{kid}/revoke", "admin"}' '{"POST", "/v1/kids/{kid}/revokes", "admin"}' \
  fail ./scripts/compat-surface.sh
fault "compat: a frozen announcement is renamed" \
  internal/announce/announce.go 'KeyRevoked = "key_revoked"' 'KeyRevoked = "key_revoke"' \
  fail ./scripts/compat-surface.sh
fault "compat: a comment on a route table changes, no name does" \
  internal/api/api.go '// AdminRoutes is the admin socket'"'"'s route table, and only those.' '// AdminRoutes is the admin socket'"'"'s route table, and only those (see the README).' \
  pass ./scripts/compat-surface.sh

# --- svg-text-fit --------------------------------------------------------
fault "svg text: a label outgrows its box" \
  docs/architecture.svg '>Publishes key sets with an overlap<' '>Publishes key sets with an overlap and keeps every retired key<' \
  fail ./scripts/svg-text-fit.sh
fault "svg text: a label leaves every box" \
  docs/delegation.svg 'y="277" font-family' 'y="2770" font-family' \
  fail ./scripts/svg-text-fit.sh
fault "svg text: a transform is not measured" \
  docs/delegation.svg '<text x="480" y="277"' '<text transform="translate(0 0)" x="480" y="277"' \
  fail ./scripts/svg-text-fit.sh
fault "svg text: a face with no measured widths" \
  docs/architecture.svg 'font-family="Helvetica, Arial, sans-serif" font-size="16" text-anchor="middle" fill="#1b1b1b">keyryx custody' 'font-family="Georgia" font-size="16" text-anchor="middle" fill="#1b1b1b">keyryx custody' \
  fail ./scripts/svg-text-fit.sh
fault "svg text: the root is not an SVG document" \
  docs/delegation.svg 'xmlns="http://www.w3.org/2000/svg"' 'xmlns="http://example.com/svg"' \
  fail ./scripts/svg-text-fit.sh
fault "svg text: a label that gets shorter keeps passing" \
  docs/architecture.svg '>approval tokens<' '>approvals<' \
  pass ./scripts/svg-text-fit.sh
if ./scripts/svg-text-fit.sh docs/no-diagrams-here >/dev/null 2>&1; then
  echo "TOOTHLESS: svg text: a path with no diagram -> pass, wanted fail" >&2
  exit 1
fi
cases=$((cases + 1))
printf "ok  %-60s (%s)\n" "svg text: a path with no diagram measures nothing" "fail"

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

# --- durability-mutants ----------------------------------------------------
# The script fails when a planted fault survives its test, and passes when the
# test still catches it. One mutant, so a case takes seconds.
fault "durability mutants: the named test stops asking for the finding" \
  internal/witness/gone_test.go 't.Fatalf("a deleted stream: %+v", got)' 't.Logf("a deleted stream: %+v", got)' \
  fail env MUTANTS=W1 ./scripts/durability-mutants.sh
fault "durability mutants: a reworded failure message" \
  internal/witness/gone_test.go '"a deleted stream: %+v"' '"a removed stream: %+v"' \
  pass env MUTANTS=W1 ./scripts/durability-mutants.sh
fault "durability mutants: a mutant whose text is gone" \
  internal/witness/witness.go 'w.streamGone(t, name, st, cmp.Or(listErr, error(fs.ErrNotExist)))' 'w.streamGone(t, name, st, cmp.Or(listErr, fs.ErrNotExist))' \
  fail env MUTANTS=W1 ./scripts/durability-mutants.sh

# --- every gate in scripts/ has a case here --------------------------------
uncovered=""
for gate in scripts/*.sh; do
  base="$(basename "$gate")"
  [ "$base" = gates-have-teeth.sh ] && continue
  grep -qF -- "./scripts/$base" "$0" || uncovered="$uncovered $base"
done
if [ -n "$uncovered" ]; then
  echo
  echo "no case in this file exercises:$uncovered" >&2
  echo "A gate with no case here is a gate nothing proves can go red." >&2
  exit 1
fi

echo
echo "$cases cases: every gate fails on its own fault and passes on what it must not catch."
