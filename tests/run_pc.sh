#!/bin/sh
# RetroTLS PC tests (needs network): real downloads compared byte for byte,
# and TLS failures that must happen. Build first: ./build.sh pc
cd "$(dirname "$0")/.."
B=build/pc/rtls_get
O=build/pc/out
mkdir -p "$O"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "PASS $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }

# 1. catalog.txt (github.io, ISRG Root X1 chain)
if $B https://manojanasuri16.github.io/RetroArchive/catalog.txt "$O/catalog.txt" >/dev/null 2>"$O/catalog.log"; then
  ok "catalog.txt: $(wc -c <"$O/catalog.txt") bytes, first line: $(head -1 "$O/catalog.txt")"
else bad "catalog.txt: $(tail -1 "$O/catalog.log")"; fi

# 2. release asset through the 302 to release-assets.githubusercontent.com
SIS_SHA=cc0a3563765ab08356a9a8961a18831653d836a15cb7a97aaa434863045a5511
if $B https://github.com/manojanasuri16/RetroCamKey/releases/download/v0.1.0/RetroCamKey.sis "$O/RetroCamKey.sis" >/dev/null 2>"$O/sis.log" &&
   [ "$(sha256sum <"$O/RetroCamKey.sis" | cut -d' ' -f1)" = "$SIS_SHA" ]; then
  ok "RetroCamKey.sis: $(wc -c <"$O/RetroCamKey.sis") bytes, sha256 matches"
else bad "RetroCamKey.sis: $(tail -1 "$O/sis.log")"; fi

# 3. chunked body
if $B https://github.com/manojanasuri16 "$O/chunked.html" >/dev/null 2>"$O/chunked.log" && grep -q "(chunked)" "$O/chunked.log" &&
   tail -c 10 "$O/chunked.html" | grep -q "</html>"; then
  ok "chunked: $(wc -c <"$O/chunked.html") bytes"
else bad "chunked body"; fi

# 4. clock before the build date: certificates checked at the build date
if $B -t 2010-01-01 https://manojanasuri16.github.io/RetroArchive/catalog.txt "$O/t2010.txt" >/dev/null 2>"$O/t2010.log" &&
   grep -q "before the build date" "$O/t2010.log"; then ok "clock in 2010 -> build date used"
else bad "clock in 2010"; fi

# must fail: expect "code=-4 detail=N"
must_fail() {   # $1 detail, $2 label, rest = rtls_get args
  d=$1; l=$2; shift 2
  r=$($B "$@" "$O/neg.bin" 2>/dev/null | head -1)
  if echo "$r" | grep -q "^code=-4 detail=$d " && [ ! -f "$O/neg.bin" ]; then ok "$l refused ($r)"
  else bad "$l: $r"; fi
}
must_fail 54 "expired.badssl.com" https://expired.badssl.com/
must_fail 62 "untrusted-root.badssl.com" https://untrusted-root.badssl.com/
must_fail 62 "self-signed.badssl.com" https://self-signed.badssl.com/
must_fail 56 "wrong.host.badssl.com" https://wrong.host.badssl.com/
must_fail 56 "SNI/name mismatch (github.io name, github.com server)" -c github.com https://manojanasuri16.github.io/RetroArchive/catalog.txt
IP=$(getent ahostsv4 github.com | head -1 | cut -d' ' -f1)
[ -n "$IP" ] && must_fail 56 "name mismatch via IP $IP" -c "$IP" https://manojanasuri16.github.io/RetroArchive/catalog.txt
must_fail 54 "clock in 2040 (leaf expired)" -t 2040-01-01 https://manojanasuri16.github.io/RetroArchive/catalog.txt

echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
