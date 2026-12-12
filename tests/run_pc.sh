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

# 5. (0.2.0) Range GET: 206 with exactly the asked bytes, equal to the full file's
if $B -H "Range: bytes=100-1123" https://manojanasuri16.github.io/RetroArchive/catalog.txt "$O/range.txt" >"$O/range.out" 2>"$O/range.log" &&
   grep -q "http=206" "$O/range.out" && [ "$(wc -c <"$O/range.txt")" = 1024 ] &&
   [ "$(tail -c +101 "$O/catalog.txt" | head -c 1024 | sha256sum)" = "$(sha256sum <"$O/range.txt")" ]; then
  ok "Range GET: 206, 1024 bytes, same as the full file"
else bad "Range GET: $(head -1 "$O/range.out")"; fi

# 6. (0.2.0) POST with headers and a JSON body (Google Trust Services chain)
printf '%s' '{"context":{"client":{"clientName":"WEB_REMIX","clientVersion":"1.20251201.01.00","hl":"en","gl":"US"}},"query":"test"}' >"$O/post.body"
if $B -H "Content-Type: application/json" -H "User-Agent: Mozilla/5.0" \
      -H "X-Goog-FieldMask: contents.tabbedSearchResultsRenderer.tabs.tabRenderer.title" \
      -D "$O/post.body" "https://music.youtube.com/youtubei/v1/search?prettyPrint=false" "$O/post.json" >"$O/post.out" 2>"$O/post.log" &&
   grep -q "tabbedSearchResultsRenderer" "$O/post.json" && grep -q "^\[.*\] POST https://" "$O/post.log"; then
  ok "POST JSON to music.youtube.com: $(wc -c <"$O/post.json") bytes"
else bad "POST: $(head -1 "$O/post.out")"; fi

# 7. (0.2.0) an image from i.ytimg.com (GTS chain), default User-Agent replaced
if $B -H "User-Agent: RetroYTM-test" https://i.ytimg.com/vi/dQw4w9WgXcQ/default.jpg "$O/thumb.jpg" >/dev/null 2>"$O/thumb.log" &&
   [ "$(head -c 3 "$O/thumb.jpg" | od -An -tx1 | tr -d ' ')" = "ffd8ff" ]; then
  ok "i.ytimg.com JPEG: $(wc -c <"$O/thumb.jpg") bytes"
else bad "i.ytimg.com: $(tail -1 "$O/thumb.log")"; fi

# 8. (0.4.0) keep-alive: 3 sequential GETs to one host = 1 TCP connect
CU=https://manojanasuri16.github.io/RetroArchive/catalog.txt
r=$($B $CU "$O/k1" $CU "$O/k2" $CU "$O/k3" 2>"$O/k.log" | grep '^code=' | tail -1)
if echo "$r" | grep -q "^code=0 .*connects=1$" && [ "$(grep -c 'reused connection to' "$O/k.log")" = 2 ] &&
   cmp -s "$O/k1" "$O/catalog.txt" && cmp -s "$O/k3" "$O/catalog.txt"; then ok "keep-alive: 3 GETs, 1 connect, 2 reused"
else bad "keep-alive: $r"; fi

# 9. (0.4.0) server closes the idle connection (-K: socket shut down) -> one transparent retry
r=$($B -K $CU "$O/s1" $CU "$O/s2" 2>"$O/s.log" | grep '^code=' | tail -1)
if echo "$r" | grep -q "^code=0 .*connects=2$" && grep -q "reused connection is stale" "$O/s.log" &&
   cmp -s "$O/s2" "$O/catalog.txt"; then ok "stale reused connection: reconnected once, body ok"
else bad "stale retry: $r"; fi
grep -q "session resumed" "$O/s.log" && ok "TLS session resumed on the forced reconnect" || bad "no session resumption on reconnect"

# 10. (0.4.0) another host -> a new connection (and the old one is dropped)
r=$($B $CU "$O/h1" https://github.com/manojanasuri16 "$O/h2" 2>"$O/h.log" | grep '^code=' | tail -1)
if echo "$r" | grep -q "^code=0 .*connects=2$" && grep -q "dropping idle connection to manojanasuri16" "$O/h.log"; then
  ok "different host: new connection"
else bad "different host: $r"; fi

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
