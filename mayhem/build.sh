#!/usr/bin/env bash
#
# mayhem/build.sh — build dwm's fuzz targets and the functional-test replay driver.
#
# dwm has no library: everything it reads comes over the X connection. Each target compiles
# dwm.c (via mayhem/harness/fuzz_dwm.c, which runs dwm's own main()), drw.c and util.c against
# the in-process fake X server mayhem/harness/fakex.c, in one patch configuration:
#   fuzz_dwm_default  upstream's default patches.def.h        (mayhem/configs/default)
#   fuzz_dwm_winicon  + window icons, systray, status2d/statuscmd, decoration hints (mayhem/configs/winicon)
#   fuzz_dwm_ipc      + the IPC patch: JSON messages on dwm's unix socket (mayhem/configs/ipc)
#   fuzz_dwm_xresources + X resources: the RESOURCE_MANAGER string via Xrm (mayhem/configs/xresources)
# Per-target patches.h/config.h, objects and binaries all go to mayhem/out/ (gitignored by
# mayhem/.gitignore), so nothing is written into the upstream tree. Binaries: mayhem/out/bin/.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:?the base image provides STANDALONE_FUZZ_MAIN}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
# upstream's own make would drop config.h/patches.h next to dwm.c, where they would shadow ours
for f in config.h patches.h; do
  [ ! -e "$f" ] || { echo "build.sh: stray $SRC/$f (from upstream make) shadows the per-target config; remove it" >&2; exit 1; }
done

B="$SRC/mayhem/out"
BIN="$B/bin"
mkdir -p "$B" "$BIN"
# upstream config.mk CPPFLAGS (Linux paths)
CPPFLAGS="-std=c99 -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_XOPEN_SOURCE=700L -DVERSION=\"6.8\" -DXINERAMA -I/usr/include/freetype2"
HARN="$SRC/mayhem/harness"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

build_target() {
  local t=$1 libs=$2 inc=${3:-} o="$B/$1"
  bash "$SRC/mayhem/configs/gen.sh" "$SRC" "$t" "$o"
  local cf="$CPPFLAGS $inc -I$o -I$HARN -I$SRC $SANITIZER_FLAGS $DEBUG_FLAGS"
  $CC $cf -fsanitize=fuzzer-no-link -c "$HARN/fuzz_dwm.c" -o "$o/fuzz_dwm.o"
  $CC $cf -fsanitize=fuzzer-no-link -c "$SRC/drw.c" -o "$o/drw.o"
  $CC $cf -fsanitize=fuzzer-no-link -c "$SRC/util.c" -o "$o/util.o"
  # the fake X server is harness, not project: no coverage instrumentation
  $CC $cf -c "$HARN/fakex.c" -o "$o/fakex.o"
  local objs="$o/fuzz_dwm.o $o/drw.o $o/util.o $o/fakex.o $B/lsan_off.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $objs $libs -o "$BIN/fuzz_dwm_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" $objs $libs -o "$BIN/fuzz_dwm_$t-standalone"
}

build_target default ""
build_target winicon "-lImlib2"
build_target ipc "-lyajl" "-I/usr/include/yajl"
# the Xrm resource-database functions are libX11's own; every other X call still goes to fakex.c
build_target xresources "-lX11"

# Functional-test replay driver: the stock configuration with the project's NORMAL flags
# (config.mk: -Os, no sanitizers) and fakex's end-of-script state dump.
o="$B/replay"
bash "$SRC/mayhem/configs/gen.sh" "$SRC" default "$o"
cf="$CPPFLAGS -I$o -I$HARN -I$SRC -Os $COVERAGE_FLAGS"
$CC $cf -c "$HARN/fuzz_dwm.c" -o "$o/fuzz_dwm.o"
$CC $cf -c "$SRC/drw.c" -o "$o/drw.o"
$CC $cf -c "$SRC/util.c" -o "$o/util.o"
$CC $cf -DFAKEX_TRACE -c "$HARN/fakex.c" -o "$o/fakex.o"
$CC $cf -c "$STANDALONE_FUZZ_MAIN" -o "$o/standalone_main.o"
$CC $COVERAGE_FLAGS "$o/standalone_main.o" "$o/fuzz_dwm.o" "$o/drw.o" "$o/util.o" "$o/fakex.o" -o "$BIN/dwm_replay"

echo "build.sh: built $(ls "$BIN" | tr '\n' ' ')"
