#!/usr/bin/env bash
#
# mayhem/build.sh — build lpac's fuzz harnesses and its Criterion test suite.
#
#  1) libeuicc + cJSON (static) with $SANITIZER_FLAGS $DEBUG_FLAGS -> mayhem/out/fuzz
#  2) each harness in mayhem/harnesses/ twice: libFuzzer (/mayhem/<t>) and standalone (/mayhem/<t>-standalone)
#  3) the full project (lpac CLI, drivers, libeuicc) + upstream's tests/ with NORMAL flags -> mayhem/out/tests
# cJSON comes from the in-image cache (/opt/toolchains/deps/cjson-<commit>/src); nothing is fetched.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

CJSON_SRC=/opt/toolchains/deps/cjson-4818f043bda624b5738384eae3a0189b2bd1f5e1/src
cd "$SRC"
OUT="$SRC/mayhem/out"
COMMON=(-G Ninja -DFETCHCONTENT_SOURCE_DIR_CJSON="$CJSON_SRC" -DFETCHCONTENT_FULLY_DISCONNECTED=ON
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF -DLPAC_DYNAMIC_LIBEUICC=OFF)

# 1) sanitized libeuicc
cmake -S . -B "$OUT/fuzz" "${COMMON[@]}" -DCMAKE_BUILD_TYPE=Debug -DLPAC_BUILD_LIBEUICC_ONLY=ON -DBUILD_TESTING=OFF \
      -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
cmake --build "$OUT/fuzz" -j"$MAYHEM_JOBS"
LIBEUICC="$OUT/fuzz/euicc/libeuicc.a"
LIBCJSON="$(find "$OUT/fuzz" -name 'libcjson.a' | head -1)"
[ -f "$LIBEUICC" ] && [ -f "$LIBCJSON" ] && [ -f ]

# 2) harnesses
INC=(-I"$SRC" -I"$SRC/cjson-ext")
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
for t in fuzz_es10 fuzz_es9p fuzz_download fuzz_es8p_metadata fuzz_derutil; do
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${INC[@]}" -c "$SRC/mayhem/harnesses/$t.c" -o "$OUT/$t.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$t.o" "$OUT/lsan_off.o" \
      "$LIBEUICC" "$LIBCJSON" -lm -o "$SRC/$t"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$t.o" "$OUT/lsan_off.o" \
      "$LIBEUICC" "$LIBCJSON" -lm -o "$SRC/$t-standalone"
done

# 2b) fuzz_stdio_drivers: the CLI's stdio APDU/HTTP drivers + lpac-utils, linked in-process. Each driver
#     exports `driver_if`, so each is compiled with that symbol renamed (no source change).
DRV=(-I"$SRC/driver" -I"$SRC/utils" -I"$CJSON_SRC" "${INC[@]}")
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${DRV[@]}" -c "$SRC/utils/lpac/utils.c" -o "$OUT/lpac_utils.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${DRV[@]}" -Ddriver_if=driver_if_apdu_stdio \
    -c "$SRC/driver/apdu/stdio.c" -o "$OUT/drv_apdu_stdio.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${DRV[@]}" -Ddriver_if=driver_if_http_stdio \
    -c "$SRC/driver/http/stdio.c" -o "$OUT/drv_http_stdio.o"
t=fuzz_stdio_drivers
# -fno-sanitize=function on this one TU only: upstream registers each driver's init as
# `(int (*)(void *))libapduinterface_init` and euicc-driver-loader calls it through that type, so
# UBSan's function check fires on the call (made here, as the loader makes it) for every input.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -fno-sanitize=function -fsanitize=fuzzer-no-link "${DRV[@]}" \
    -c "$SRC/mayhem/harnesses/$t.c" -o "$OUT/$t.o"
DRV_OBJS=("$OUT/drv_apdu_stdio.o" "$OUT/drv_http_stdio.o" "$OUT/lpac_utils.o" "$OUT/lsan_off.o")
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$t.o" "${DRV_OBJS[@]}" \
    "$LIBEUICC" "$LIBCJSON" -lm -o "$SRC/$t"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$t.o" "${DRV_OBJS[@]}" \
    "$LIBEUICC" "$LIBCJSON" -lm -o "$SRC/$t-standalone"

# 3) full project + upstream Criterion tests, normal flags (pcsc/curl backends off: no hardware/network here)
cmake -S . -B "$OUT/tests" "${COMMON[@]}" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
      -DLPAC_WITH_APDU_PCSC=OFF -DLPAC_WITH_HTTP_CURL=OFF \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build "$OUT/tests" -j"$MAYHEM_JOBS"
