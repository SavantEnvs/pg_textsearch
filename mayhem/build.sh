#!/usr/bin/env bash
#
# mayhem/build.sh — build pg_textsearch (a PGXS PostgreSQL extension) twice and the fuzz harnesses.
#
# PostgreSQL 17.7 itself is a pinned, uninstrumented dependency baked into the image at
# $PG_DEPS (/opt/toolchains/deps/postgresql-17.7; see mayhem/Dockerfile). Its install tree is
# relocatable, so this script copies it under mayhem/out/ (gitignored) and installs the extension
# into the copy — nothing is fetched, and nothing outside /mayhem is written:
#   mayhem/out/pg-test  normal upstream flags; mayhem/test.sh runs upstream's pg_regress suite on it
#   mayhem/out/pg       pg_textsearch.so with $SANITIZER_FLAGS + SanCov (-fsanitize=fuzzer-no-link),
#                       the fuzz harnesses in bin/ (which link the backend in-process and dlopen the
#                       .so from this prefix via shared_preload_libraries), and template/, the initdb
#                       data directory each harness copies to $TMPDIR at start-up.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${PG_DEPS:=/opt/toolchains/deps/postgresql-17.7}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"
M="$SRC/mayhem"
OUT="$M/out"
# harness name -> FUZZ_MODE in mayhem/harnesses/pgts_fuzz.c
TARGETS="fuzz_sql_session:1 fuzz_bm25_index_query:2 fuzz_bm25vector_in:3 fuzz_bm25vector_recv:4 fuzz_bm25query_io:5 fuzz_bm25_index_lifecycle:6"

# A private, relocatable copy of the PostgreSQL install tree (bin/initdb, PGXS, catalog data).
make_prefix() {
    local p="$1"
    mkdir -p "$p"
    cp -R "$PG_DEPS/bin" "$PG_DEPS/include" "$PG_DEPS/share" "$p/"
    mkdir -p "$p/lib"
    # pkglibdir == libdir here (the prefix path contains "postgres"); skip the link-only archives
    find "$PG_DEPS/lib" -mindepth 1 -maxdepth 1 ! -name '*.a' -exec cp -R {} "$p/lib/" \;
    chmod -R u+w "$p"
}

# 1) Normal-flags extension build for the functional suite.
make_prefix "$OUT/pg-test"
make -s clean PG_CONFIG="$OUT/pg-test/bin/pg_config" >/dev/null
make -s -j"$MAYHEM_JOBS" PG_CONFIG="$OUT/pg-test/bin/pg_config" CC="$CC" \
    PG_CFLAGS="$COVERAGE_FLAGS" PG_LDFLAGS="$COVERAGE_FLAGS" >/dev/null
make -s install PG_CONFIG="$OUT/pg-test/bin/pg_config" >/dev/null
# Upstream's standalone C unit tests (Makefile targets test-compression, test-segment-io-limits),
# compiled the same way, against the same headers, for mayhem/test.sh to run.
PGC="$OUT/pg-test/bin/pg_config"
T="$OUT/pg-test/unit"
mkdir -p "$T"
# shellcheck disable=SC2046
$CC $("$PGC" --cflags) $("$PGC" --cppflags) $COVERAGE_FLAGS -std=gnu11 -Isrc -isystem "$("$PGC" --includedir-server)" \
    -isystem "$("$PGC" --includedir)" test/scripts/compression_test.c -o "$T/compression_test"
# shellcheck disable=SC2046
$CC $("$PGC" --cflags) $("$PGC" --cppflags) $COVERAGE_FLAGS -DTP_TEST_NO_AVX2 -std=gnu11 -Isrc \
    -isystem "$("$PGC" --includedir-server)" -isystem "$("$PGC" --includedir)" \
    test/scripts/compression_test.c -o "$T/compression_test_no_avx2"
$CC $COVERAGE_FLAGS -std=gnu11 -Isrc -I"$("$PGC" --includedir-server)" -I"$("$PGC" --includedir)" \
    test/scripts/segment_io_limits_test.c -o "$T/segment_io_limits_test"

# 2) Sanitized + SanCov-instrumented extension for the fuzz targets.
P="$OUT/pg"
make_prefix "$P"
FUZZ_CFLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
make -s clean PG_CONFIG="$P/bin/pg_config" >/dev/null
make -s -j"$MAYHEM_JOBS" PG_CONFIG="$P/bin/pg_config" CC="$CC" PG_CFLAGS="$FUZZ_CFLAGS" \
    PG_LDFLAGS="$SANITIZER_FLAGS" >/dev/null
make -s install PG_CONFIG="$P/bin/pg_config" >/dev/null
make -s clean PG_CONFIG="$P/bin/pg_config" >/dev/null

# 3) Harnesses: the whole backend (libpostgres_backend.a, main() renamed) in-process, exported so the
#    dlopen'ed extension resolves its server symbols against it.
B="$OUT/obj"
mkdir -p "$B"
INC="-I$P/include/server"
PGLIBS="-Wl,--whole-archive $PG_DEPS/lib/libpostgres_backend.a -Wl,--no-whole-archive \
    $PG_DEPS/lib/libpgcommon_srv.a $PG_DEPS/lib/libpgport_srv.a -lpthread -ldl -lrt -lm -Wl,--export-dynamic"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
for t in $TARGETS; do
    name="${t%%:*}" mode="${t##*:}"
    $CC $FUZZ_CFLAGS -DFUZZ_MODE="$mode" $INC -c "$M/harnesses/pgts_fuzz.c" -o "$B/$name.o"
    # shellcheck disable=SC2086
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$name.o" "$B/lsan_off.o" $PGLIBS -o "$P/bin/$name"
    # shellcheck disable=SC2086
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/$name.o" "$B/standalone_main.o" "$B/lsan_off.o" $PGLIBS \
        -o "$P/bin/$name-standalone"
done

# 4) Template data directory (initdb refuses to run as root; the image builds as `mayhem`).
rm -rf "$P/template"
"$P/bin/initdb" -D "$P/template" -U postgres -A trust -E UTF8 --locale=C --no-sync >/dev/null
chmod -R go+rX "$P/template"
