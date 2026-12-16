#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

LY=/opt/toolchains/deps/libyang-6.5.2
LY_LIBS="$LY/lib/libyang.a -lpcre2-8 -lm -lpthread -ldl -lrt"
# sysrepo's own optional deps stay off; plugind/notifd daemons and the CLIs are not fuzzed.
SR_OPTS=(-DCMAKE_PREFIX_PATH="$LY" -DCMAKE_BUILD_TYPE=Debug -DENABLE_EXAMPLES=OFF
         -DREPO_SHM_SETUP=OFF -DNOTIFD_SETUP=OFF -DINSTALL_SYSCTL_CONF=OFF
         -DENABLE_SYSREPO_PLUGIND=OFF -DENABLE_SYSREPO_NOTIFD=OFF -DENABLE_SYSREPOCTL=OFF
         -DENABLE_SYSREPOCFG=OFF -DREPO_PATH=/tmp/sysrepo-repo -DENABLE_VALGRIND_TESTS=OFF)

# sysrepo loads its internal YANG modules from YANG_MODULE_DIR at run time (normally the install
# dir); stage them in the (gitignored) build tree instead of installing.
YANG_DIR="$SRC/mayhem/build-fuzz/yang"
mkdir -p "$YANG_DIR"
cp -f modules/*.yang modules/subscribed_notifications/*.yang "$YANG_DIR/"
SR_OPTS+=(-DYANG_MODULE_DIR="$YANG_DIR")

# 1) libsysrepo, static, instrumented with the sanitizers + DWARF 3 (build dir is gitignored).
cmake -S . -B mayhem/build-fuzz "${SR_OPTS[@]}" -DBUILD_SHARED_LIBS=OFF -DENABLE_TESTS=OFF \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS" --target sysrepo
SR_INC=(-I"$SRC/mayhem/build-fuzz/include" -I"$SRC/src/utils" -I"$LY/include")
SR_LIB="$SRC/mayhem/build-fuzz/libsysrepo.a"

# 2) Harnesses: libFuzzer binary + standalone reproducer each, all with the LSan-off hook.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build-fuzz/standalone_main.o
for h in fuzz_sr_log_syslog.cpp fuzz_udp_notif.c fuzz_srsn_read_notif.c fuzz_sr_xpath.c fuzz_sysrepocfg.c \
         fuzz_sr_edit_items.c fuzz_sr_rpc_notif.c; do
  name="${h%.*}"
  case "$h" in *.cpp) cc="$CXX" ;; *) cc="$CC" ;; esac
  $cc $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -DSR_SRC_DIR="\"$SRC\"" "${SR_INC[@]}" -c "mayhem/harnesses/$h" \
      -o "mayhem/build-fuzz/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "mayhem/build-fuzz/$name.o" mayhem/build-fuzz/lsan_off.o \
      "$SR_LIB" $LY_LIBS -o "/mayhem/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "mayhem/build-fuzz/$name.o" mayhem/build-fuzz/standalone_main.o \
      mayhem/build-fuzz/lsan_off.o "$SR_LIB" $LY_LIBS -o "/mayhem/$name-standalone"
done

# 3) Upstream's cmocka test suite with the project's normal flags (run by mayhem/test.sh).
cmake -S . -B mayhem/build-tests "${SR_OPTS[@]}" -DBUILD_SHARED_LIBS=ON -DENABLE_TESTS=ON \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-tests -j"$MAYHEM_JOBS" --target test_udp_notif test_edit test_copy_config test_get test_validation
