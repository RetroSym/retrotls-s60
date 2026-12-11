#!/bin/sh
# RetroTLS build.
# build_bearssl: BearSSL (third_party/bearssl, v0.6) as a static library
#   - bearssl.lib for S60 3rd FP2 (symbian-sdk/s60_32, N79) and FP1
#     (symbian-s60v3-toolchain/s60_31, N82), into each EPOCROOT's
#     epoc32/release/armv5/{urel,udeb}; link it with STATICLIBRARY bearssl.lib
#   - build/pc/libbearssl.a with the host gcc, for PC tests of client logic
# C compiled directly with arm-none-symbianelf-gcc (not via an .mmp, see the
# symbian-dev skill), same code generation flags as gcce.mk. No C library:
# string.h from libc/, stdint.h/stdio.h/stdlib.h from libc/symbian/ (rtls_* in
# libc/rtls_libc.c), limits.h/stddef.h from GCC.
# Config: no OS entropy (seed injected by the caller), no OS time (set with
# br_x509_minimal_set_time), 32-bit, little-endian, no unaligned access,
# no asm/intrinsics.
set -e
cd "$(dirname "$0")"
HERE=$(pwd)
NOKIA=$(cd .. && pwd)
SDK=${SDK:-$NOKIA/symbian-sdk}
TC=${TC:-$NOKIA/symbian-s60v3-toolchain}
BSSL=third_party/bearssl
# Symbian targets "label|EPOCROOT|compiler bin": fp2 (N79), fp1 (N82) for
# PyS60 1.4.5, py25 = the S60 3.2 SDK with the PyS60 2.0 plug-in (808)
TARGETS="fp2|$SDK/s60_32/|$SDK/csl-gcc/bin fp1|$TC/s60_31/|$TC/csl-gcc/bin py25|$TC/s60_32/|$TC/csl-gcc/bin"

BR_DEFS="-DBR_USE_URANDOM=0 -DBR_USE_GETENTROPY=0 -DBR_USE_WIN32_RAND=0 \
 -DBR_USE_UNIX_TIME=0 -DBR_USE_WIN32_TIME=0 -DBR_RDRAND=0 -DBR_64=0 \
 -DBR_LOMUL=0 -DBR_INT128=0 -DBR_UMUL128=0 -DBR_LE_UNALIGNED=0 \
 -DBR_BE_UNALIGNED=0 -DBR_ARMEL_CORTEXM_GCC=0 -DBR_AES_X86NI=0 \
 -DBR_SSE2=0 -DBR_POWER8=0"

bearssl_sources() {
  find "$BSSL/src" -name '*.c' | sort
  echo libc/rtls_libc.c
}

# $1 = compiler, $2 = ar, $3 = obj dir, $4.. = extra flags
compile_bearssl() {
  cc=$1; ar=$2; obj=$3; shift 3
  rm -rf "$obj"; mkdir -p "$obj"
  for f in $(bearssl_sources); do
    o=$obj/$(echo "$f" | sed 's|/|_|g; s|\.c$|.o|')
    $cc "$@" -Ilibc -I"$BSSL/inc" -I"$BSSL/src" $BR_DEFS -c "$f" -o "$o" || return 1
  done
}

build_bearssl() {
  # Symbian (FP2 and FP1)
  for t in $TARGETS; do
    label=${t%%|*}; rest=${t#*|}; root=${rest%%|*}; bin=${rest#*|}
    mkdir -p "build/$label"
    (
      export EPOCROOT=$root
      export PATH=$bin:$PATH
      gccinc=$(dirname "$(arm-none-symbianelf-gcc -print-libgcc-file-name)")/include
      compile_bearssl arm-none-symbianelf-gcc arm-none-symbianelf-ar "build/$label/obj" \
        -std=gnu99 -O2 -fno-unit-at-a-time -march=armv5t -mapcs -msoft-float \
        -fexceptions -pipe -Wall -nostdinc -Ilibc/symbian -I"$gccinc" -DNDEBUG \
        -D__SYMBIAN32__ -D__GCCE__ -D__EPOC32__ -D__MARM__ -D__EABI__ -D__MARM_ARMV5__ \
        >"build/$label/build.log" 2>&1 || { echo "$label: compile failed"; tail -40 "build/$label/build.log"; exit 1; }
      for v in urel udeb; do
        d="${EPOCROOT}epoc32/release/armv5/$v"
        mkdir -p "$d"; rm -f "$d/bearssl.lib"
        arm-none-symbianelf-ar rcs "$d/bearssl.lib" build/$label/obj/*.o
      done
      echo "$label: $(wc -c <"${EPOCROOT}epoc32/release/armv5/urel/bearssl.lib") bytes ${EPOCROOT}epoc32/release/armv5/urel/bearssl.lib, $(grep -c 'warning' "build/$label/build.log" || true) warnings"
    )
  done
  # PC
  mkdir -p build/pc
  compile_bearssl gcc ar build/pc/obj -std=gnu99 -O2 -Wall \
    -DNDEBUG \
    >build/pc/build.log 2>&1 || { echo "pc: compile failed"; tail -40 build/pc/build.log; exit 1; }
  rm -f build/pc/libbearssl.a
  ar rcs build/pc/libbearssl.a build/pc/obj/*.o
  echo "pc: $(wc -c <build/pc/libbearssl.a) bytes build/pc/libbearssl.a, $(grep -c 'warning' build/pc/build.log || true) warnings"
}

# --------------------------------------------------------------- core
# Trust anchors: generated from /etc/ssl/certs by tools/gen_ta.py (system
# python3), into build/gen/rtls_ta.c, together with the build date.
gen_ta() {
  mkdir -p build/gen
  python3 tools/gen_ta.py build/gen/rtls_ta.c
}

CORE_SRC="core/rtls.c build/gen/rtls_ta.c"

build_core_pc() {
  mkdir -p build/pc/core
  for f in $CORE_SRC; do
    gcc -std=gnu99 -O2 -Wall -Wextra -Wno-unused-parameter -Ilibc -Icore -I"$BSSL/inc" \
      -c "$f" -o "build/pc/core/$(basename "$f" .c).o"
  done
  gcc -std=gnu99 -O2 -Wall -Icore -I"$BSSL/inc" tests/rtls_get.c build/pc/core/*.o \
    build/pc/libbearssl.a -o build/pc/rtls_get
  echo "pc: build/pc/rtls_get ($(wc -c <build/pc/rtls_get) bytes)"
}

# rtlscore.lib (core + trust anchors) for both EPOCROOTs, same flags as bearssl.lib
build_core_symbian() {
  for t in $TARGETS; do
    label=${t%%|*}; rest=${t#*|}; root=${rest%%|*}; bin=${rest#*|}
    (
      export EPOCROOT=$root
      export PATH=$bin:$PATH
      gccinc=$(dirname "$(arm-none-symbianelf-gcc -print-libgcc-file-name)")/include
      obj=build/$label/core
      rm -rf "$obj"; mkdir -p "$obj"
      for f in $CORE_SRC; do
        arm-none-symbianelf-gcc -std=gnu99 -O2 -fno-unit-at-a-time -march=armv5t -mapcs -msoft-float \
          -fexceptions -pipe -Wall -nostdinc -Ilibc/symbian -Ilibc -I"$gccinc" -Icore -I"$BSSL/inc" \
          -DNDEBUG -D__SYMBIAN32__ -D__GCCE__ -D__EPOC32__ -D__MARM__ -D__EABI__ -D__MARM_ARMV5__ \
          -c "$f" -o "$obj/$(basename "$f" .c).o" || exit 1
      done
      for v in urel udeb; do
        d="${EPOCROOT}epoc32/release/armv5/$v"
        mkdir -p "$d"; rm -f "$d/rtlscore.lib"
        arm-none-symbianelf-ar rcs "$d/rtlscore.lib" "$obj"/*.o
      done
      echo "$label: $(wc -c <"${EPOCROOT}epoc32/release/armv5/urel/rtlscore.lib") bytes rtlscore.lib"
    ) || { echo "$label: core compile failed"; exit 1; }
  done
}

# --------------------------------------------------------------- pyd
# retrotls.pyd through abld, in a scratch copy per SDK (abld writes per-SDK
# files next to the .mmp): build/<label>/pyd. $1 label, $2 EPOCROOT, $3 PATH,
# $4 mmp name (default retrotls), $5 output name (default retrotls.pyd)
build_pyd_with() {
  label=$1
  mmp=${4:-retrotls}
  pyd=${5:-retrotls.pyd}
  rm -rf "build/$label/pyd"
  mkdir -p "build/$label/pyd" "build/$label/out"
  cp -r symbian core "build/$label/pyd/"
  printf 'PRJ_PLATFORMS\nGCCE\n\nPRJ_MMPFILES\n%s.mmp\n' "$mmp" >"build/$label/pyd/symbian/group/bld.inf"
  rm -f "$2epoc32/release/gcce/urel/$pyd"
  (
    export EPOCROOT=$2
    export PATH=$3:$PATH
    cd "build/$label/pyd/symbian/group"
    bldmake bldfiles && abld build gcce urel
  ) >"build/$label/pyd.log" 2>&1 || true
  rel="$2epoc32/release/gcce/urel"
  # abld does not always return an error code: look at what it produced
  if grep -qE "\*\*\*|error:|Error:|undefined reference" "build/$label/pyd.log" ||
     [ ! -f "$rel/$pyd" ]; then
    echo "$label: $pyd build failed:"
    grep -E "\*\*\*|error|Error|undefined|warning" "build/$label/pyd.log" | head -60
    exit 1
  fi
  cp "$rel/$pyd" "build/$label/out/"
  grep -iE "warning" "build/$label/pyd.log" | grep -v "^make" | head -20 || true
  echo "$label: $pyd $(wc -c <"build/$label/out/$pyd") bytes"
}

build_pyd() {
  build_pyd_with fp1 "$TC/s60_31/" "$TC/gnupoc-bin:$TC/csl-gcc/bin"
  build_pyd_with fp2 "$SDK/s60_32/" "$SDK/gnupoc-bin:$SDK/csl-gcc/bin"
  # PyS60 2.0 (Python 2.5) build: kf_retrotls.pyd, needs the 2.0 SDK plug-in
  if [ -f "$TC/s60_32/epoc32/release/armv5/lib/python25.dso" ]; then
    build_pyd_with py25 "$TC/s60_32/" "$TC/gnupoc-bin:$TC/csl-gcc/bin" retrotls_py25 kf_retrotls.pyd
  else
    echo "py25: no PyS60 2.0 plug-in in $TC/s60_32, kf_retrotls.pyd not built"
  fi
}

# --------------------------------------------------------------- test SIS
# dist/RetroTLS-test.sis: a PyS60 test app (test/pys60/retrotls_test.py) with
# retrotls.pyd in \sys\bin. The pyd linked against the FP1 SDK goes in: what
# links against Symbian 9.2 runs on 9.3, so one file serves the N82 and N79.
# Installs to C: (no memory-card resource fix needed), writes to E:\.
TOOLS=${TOOLS:-$NOKIA/retrosend/tools}
PY=${PY:-$TOOLS/mamba/py27/bin/python2}
ENS=${ENS:-$TOOLS/ensymble/src/ensymble.py}
TEST_UID=0xE7A3D5F4

build_sis() {
  VERSION=$(sed -n 's/^VERSION = u"\([0-9.]*\)".*/\1/p' test/pys60/retrotls_test.py)
  [ -n "$VERSION" ] || { echo "VERSION not found in test/pys60/retrotls_test.py"; exit 1; }
  python3 tools/check_py22.py test/pys60/retrotls_test.py
  python3 tools/check_ints.py test/pys60/retrotls_test.py
  [ -x "$PY" ] || { echo "no Python 2.7 at $PY"; exit 1; }
  [ -f "$ENS" ] || { echo "no Ensymble at $ENS"; exit 1; }
  mkdir -p test/pys60/cert dist
  if [ ! -f test/pys60/cert/retrotls_key.pem ]; then
    openssl req -x509 -newkey rsa:1024 -sha1 -nodes \
      -not_before 20080101000000Z -not_after 20371231000000Z \
      -subj "/CN=RetroTLS/O=RetroTLS" \
      -keyout test/pys60/cert/retrotls_key.pem -out test/pys60/cert/retrotls_cert.pem 2>/dev/null
    openssl rsa -in test/pys60/cert/retrotls_key.pem -traditional \
      -out test/pys60/cert/retrotls_key.pem 2>/dev/null
  fi
  rm -rf build/sis && mkdir -p build/sis/app/root/sys/bin
  cp test/pys60/retrotls_test.py build/sis/app/default.py
  cp build/fp1/out/retrotls.pyd build/sis/app/root/sys/bin/
  { cat LICENSE; echo; echo "---- BearSSL licence ----"; cat "$BSSL/LICENSE.txt"; } >build/sis/app/LICENSE.txt
  "$PY" "$ENS" py2sis --uid=$TEST_UID --appname=RetroTLStest --version="$VERSION" \
    --caption="RetroTLS test" --shortcaption="RetroTLS" --vendor=RetroTLS \
    --icon=test/pys60/icon.svg \
    --caps=NetworkServices+LocalServices+ReadUserData+WriteUserData+UserEnvironment+Location \
    --heapsize=4k,4M --drive=C --extrasdir=root \
    --cert=test/pys60/cert/retrotls_cert.pem --privkey=test/pys60/cert/retrotls_key.pem \
    build/sis/app dist/RetroTLS-test.sis </dev/null >build/sis/py2sis.log 2>&1 || {
    cat build/sis/py2sis.log; exit 1; }
  grep -i warn build/sis/py2sis.log || true
  python3 tools/check_sis_platform.py dist/RetroTLS-test.sis
  cp build/fp1/out/retrotls.pyd dist/retrotls.pyd
  cp build/fp2/out/retrotls.pyd dist/retrotls_fp2build.pyd
  extra=""
  if [ -f build/py25/out/kf_retrotls.pyd ]; then
    cp build/py25/out/kf_retrotls.pyd dist/kf_retrotls.pyd
    extra=kf_retrotls.pyd
  fi
  [ -f dist/RetroTLS-test-pys60-2.0.sis ] && extra="$extra RetroTLS-test-pys60-2.0.sis"
  (cd dist && sha256sum RetroTLS-test.sis retrotls.pyd retrotls_fp2build.pyd $extra > SHA256SUMS.txt)
  ls -l dist
}

# dist/RetroTLS-test-pys60-2.0.sis: the same test app for Python for S60 2.0
# (Nokia 808), with kf_retrotls.pyd (build/py25/out). Packaged with the 2.0
# packager that SymbioLink generates (scripts/ensymble20.py); self-signed with
# the test cert; depends only on platform 0x101F7961 and the 2.0 runtime.
build_sis20() {
  VERSION=$(sed -n 's/^VERSION = u"\([0-9.]*\)".*/\1/p' test/pys60/retrotls_test.py)
  T=${PYS60_20:-$TC/pys60-2.0.0}
  [ -f build/py25/out/kf_retrotls.pyd ] || { echo "no build/py25/out/kf_retrotls.pyd: ./build.sh pyd"; exit 1; }
  [ -f test/pys60/cert/retrotls_key.pem ] || { echo "no test cert: run ./build.sh sis first"; exit 1; }
  rm -rf build/sis20 && mkdir -p build/sis20/app/extras/sys/bin
  cp test/pys60/retrotls_test.py build/sis20/app/default.py
  cp build/py25/out/kf_retrotls.pyd build/sis20/app/extras/sys/bin/
  ENS20=$HERE/build/sis20/ensymble20
  "$PY" "$NOKIA/symbiolink/scripts/ensymble20.py" "$T/src/src/tools/py2sis/ensymble" \
    "$T/packager/PythonForS60" "$ENS20" >/dev/null
  (cd "$ENS20" && "$PY" ensymble.py py2sis --uid=$TEST_UID --appname=RetroTLStest \
    --version="$VERSION" --caption="RetroTLS test" --shortcaption="RetroTLS" --vendor=RetroTLS \
    --icon="$HERE/test/pys60/icon.svg" \
    --caps=NetworkServices+LocalServices+ReadUserData+WriteUserData+UserEnvironment \
    --heapsize=4k,4M --sourcecode --mode=pys60 --platform-uid=0x101f7961 \
    --extrasdir=extras --cert="$HERE/test/pys60/cert/retrotls_cert.pem" \
    --privkey="$HERE/test/pys60/cert/retrotls_key.pem" \
    "$HERE/build/sis20/app" "$HERE/dist/RetroTLS-test-pys60-2.0.sis" </dev/null) \
    >build/sis20/py2sis.log 2>&1 || { cat build/sis20/py2sis.log; exit 1; }
  python3 tools/check_sis_platform.py dist/RetroTLS-test-pys60-2.0.sis
  (cd dist && sha256sum RetroTLS-test.sis RetroTLS-test-pys60-2.0.sis retrotls.pyd \
    retrotls_fp2build.pyd kf_retrotls.pyd > SHA256SUMS.txt)
  ls -l dist/RetroTLS-test-pys60-2.0.sis
}

need_bearssl() {
  [ -f build/pc/libbearssl.a ] && [ -f "$SDK/s60_32/epoc32/release/armv5/urel/bearssl.lib" ] &&
    [ -f "$TC/s60_31/epoc32/release/armv5/urel/bearssl.lib" ] &&
    [ -f "$TC/s60_32/epoc32/release/armv5/urel/bearssl.lib" ] || build_bearssl
}

what=${1:-all}
case $what in
  bearssl) build_bearssl ;;
  pc) need_bearssl; gen_ta; build_core_pc ;;
  core) need_bearssl; gen_ta; build_core_pc; build_core_symbian ;;
  pyd) need_bearssl; gen_ta; build_core_symbian; build_pyd ;;
  sis) build_sis ;;
  sis20) build_sis20 ;;
  all) need_bearssl; gen_ta; build_core_pc; build_core_symbian; build_pyd; build_sis ;;
  *) echo "usage: build.sh [all|bearssl|pc|core|pyd|sis|sis20]"; exit 2 ;;
esac
