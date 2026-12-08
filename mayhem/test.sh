#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own SQL regression suite (test/sql/*.sql vs golden test/expected/*.out), run by
# PostgreSQL's pg_regress against a throw-away server that preloads the normal-flags build of the
# extension (mayhem/out/pg-test, built by build.sh), configured like upstream's CI server
# (.github/workflows/ci.yml). Every test diffs real query output, so a neutered server/extension
# fails it. The list is upstream's own REGRESS, evaluated by make from the Makefile (no copy kept
# here). That evaluation drops INJECTION_REGRESS by itself, as upstream's Makefile does for a server
# without --enable-injection-points: those 12 tests need injection points and the
# test/modules/pg_textsearch_test helper module, which this server does not have.
# Then upstream's standalone C unit tests (Makefile test-compression, test-segment-io-limits).
P="$SRC/mayhem/out/pg-test"
REGRESS="$P/lib/pgxs/src/test/regress/pg_regress"
U="$P/unit"
UNIT="compression_test compression_test_no_avx2 segment_io_limits_test"
for f in "$P/bin/initdb" "$P/bin/pg_ctl" "$P/bin/psql" "$REGRESS" "$P/lib/pg_textsearch.so" \
         $(for u in $UNIT; do echo "$U/$u"; done); do
  [ -x "$f" ] || [ -f "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf pg_regress 0 1; exit 1; }
done
TESTS="$(make -s --no-print-directory -C "$SRC" -f Makefile -f <(printf 'print-REGRESS:\n\t@echo $(REGRESS)\n') \
          PG_CONFIG="$P/bin/pg_config" print-REGRESS)"
total=$(echo $TESTS | wc -w)
if [ "$total" -lt 1 ]; then echo "could not read REGRESS from the Makefile" >&2; emit_ctrf pg_regress 0 1; exit 1; fi
echo "pg_regress: $total tests from the Makefile's REGRESS"
W="$(mktemp -d "${TMPDIR:-/tmp}/pgts-test-XXXXXX")"
PORT=$(( 20000 + RANDOM % 20000 ))
cleanup() { "$P/bin/pg_ctl" -D "$W/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
passed=0
if "$P/bin/initdb" -D "$W/data" -U postgres -A trust -E UTF8 --locale=C --no-sync >"$W/initdb.log" 2>&1 \
   && "$P/bin/pg_ctl" -D "$W/data" -w -l "$W/server.log" -o "-c shared_preload_libraries=pg_textsearch -c fsync=off -c shared_buffers=256MB -c max_connections=20 -c listen_addresses='' -k $W -p $PORT" start >/dev/null; then
  mkdir -p "$W/out"
  # shellcheck disable=SC2086
  "$REGRESS" --bindir="$P/bin" --host="$W" --port="$PORT" --user=postgres \
      --dbname=contrib_regression --inputdir="$SRC/test" --expecteddir="$SRC/test" --outputdir="$W/out" \
      $TESTS >"$W/regress.log" 2>&1 || true
  cat "$W/regress.log"
  passed=$(grep -cE '^ok [0-9]+ ' "$W/regress.log" || true)
  [ -f "$W/out/regression.diffs" ] && head -200 "$W/out/regression.diffs"
else
  cat "$W"/*.log >&2 || true
fi
failed=$(( total - passed ))
for u in $UNIT; do
  total=$(( total + 1 ))
  if "$U/$u"; then echo "ok unit $u"; passed=$(( passed + 1 )); else echo "not ok unit $u"; failed=$(( failed + 1 )); fi
done
emit_ctrf pg_regress "$passed" "$failed" 0
