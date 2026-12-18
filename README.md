# RetroTLS

HTTPS (TLS 1.2) downloads for Python for S60 1.4.5 on S60v3 phones
(FP2 and FP1; the N79 and N82 are the ones tested). The phones' own TLS stack cannot talk to
today's servers, so RetroTLS brings its own: [BearSSL](https://www.bearssl.org/)
0.6, a small HTTP/1.1 client and six embedded root certificates, packed into a
native Python module, `retrotls.pyd`. With it, PyS60 apps such as RetroStore
can download straight from GitHub (`github.com`, `github.io`,
`release-assets.githubusercontent.com`) without a plain-HTTP relay.

## 0.4.0 (2026-12-12): keep-alive and TLS session resumption

The worker keeps one idle TLS connection (HTTP/1.1 keep-alive) to the last
host:port and reuses it for the next request, so repeated requests skip the
TCP and TLS handshakes. Kept only after a response that was read completely
(content-length or last chunk); dropped on `Connection: close`, HTTP/1.0, any
error, redirect, cancel, `shutdown()`, another host or IAP, or more than 25 s
idle (checked when the next job starts). If a reused connection fails before
any response byte, the request is retried once on a new connection (also
POST). Up to 4 TLS sessions (per host, 30 min) are remembered, so a forced
reconnect resumes the session. Python API unchanged. The log shows
`reused connection to H` or `new connection to H` per request, and
`session resumed`. PC tests 8-10 in `tests/run_pc.sh` cover reuse, the stale
retry (`rtls_get -K`) and a host change. Untested on the phone.

## 0.2.0 (2026-12-11)

- New call `request(url, path, headers, body[, iap[, flags]])`: extra request
  headers (`"Name: value"` lines joined by `"\r\n"`; a `User-Agent` or `Accept`
  line replaces the default one), a POST body (empty body = GET), and the flag
  `retrotls.APPEND` (write after the end of an existing file; on failure the
  file is cut back to its old size instead of deleted). `start()` is unchanged.
  206 answers to a `Range` request count as success. On a 301/302/303 redirect a
  POST becomes a GET without body; 307/308 keep both.
- Core: `rtls_request(ctx, url, &req, io, days, secs, &res)` with
  `rtls_req {method, headers, body, body_len}`; `rtls_get` = `rtls_request` with
  no request details.
- Two more roots: GTS Root R1 and GTS Root R4 (Google Trust Services: youtube.com,
  googlevideo.com, ytimg.com, googleusercontent.com). 8 roots in all.
- `kf_retrotls.pyd`: the same source built for Python for S60 2.0 (Python 2.5,
  `retrotls_py25.mmp`, UID 0xE7A3D502) against the S60 3.2 SDK with the PyS60
  2.0 plug-in (`symbian-s60v3-toolchain/s60_32`). `./build.sh pyd` builds all
  three (FP1, FP2, py25). Shipped inside [RetroYTM](https://github.com/RetroSym/RetroYTM); on a real Nokia 808 it
  loads and carries RetroYTM's API calls, thumbnails and song downloads.
- Connect tries every IPv4 address of a host (short per-address timeout;
  this was the unreleased 0.1.1).
- PC harness: `rtls_get [-X METHOD] [-H 'Name: value']... [-D BODYFILE] URL OUT`.
  `tests/run_pc.sh`: 14/14 pass (new: Range GET 206, POST JSON to
  music.youtube.com, i.ytimg.com JPEG).
- RetroTLS-test SIS 0.2.0 rebuilt (FP1 pyd inside, as before); not run on a
  phone again for this release.
- New `RetroTLS-test-pys60-2.0.sis` (`./build.sh sis20`): the same test app for
  Python for S60 2.0 with `kf_retrotls.pyd`. **4/4 passed on a real Nokia 808**
  (Symbian Belle, firmware 112.020.0311, Wi-Fi access point, 2026-12-11):
  catalog.txt from github.io, RetroCamKey.sis through GitHub's 302 redirect
  (13452 bytes), expired certificate refused (X509_EXPIRED), wrong host
  refused (X509_BAD_SERVER_NAME). Use Options > Run with access point on the
  808; its default connection does not start on its own.

## Status (2026-11-29, version 0.1.0)

| Part | State |
|---|---|
| Portable core (`core/`) | **Tested on the PC** against the real servers, 11/11 tests pass (below) |
| PC harness `rtls_get` (`tests/`) | Works |
| Symbian glue, `retrotls.pyd` (`symbian/`) | **Compiles and links** with the FP1 SDK (shipped) and the FP2 SDK. **Verified on a real Nokia N79**: 4/4 phone tests (github.io, GitHub release with redirect, expired and wrong-host refused) and RetroStore 0.7.0 downloads (2 MB app). N82 not tested yet |
| Test app `dist/RetroTLS-test.sis` | Built, platform dependency checked. **Not installed on a phone yet** |

Nothing here has run on the N79 or N82 yet. The PC tests show that the TLS, certificate,
redirect and HTTP code works. The Symbian socket, connection, thread and
entropy code has only been compiled.

## What it does

- TLS 1.2 only, with BearSSL. Cipher suites: ECDHE-ECDSA/ECDHE-RSA with
  ChaCha20-Poly1305, AES-128-GCM, AES-128-CBC-SHA256, and RSA AES-128-GCM and
  AES-128-CBC-SHA256 as a fallback. Curves are BearSSL's defaults (P-256, P-384, P-521, X25519).
- Sends SNI and checks the host name in the certificate (BearSSL x509 minimal).
- Eight roots are built in, generated from `/etc/ssl/certs` by `tools/gen_ta.py`: ISRG Root X1 and X2,
  USERTrust RSA and ECC, Sectigo Public Server Authentication Root R46 and E46, and
  GTS Root R1 and R4.
  See `docs/HOSTS.md` for which host needs which root.
- Certificate time: the caller passes the time in (on the phone, the UTC clock). If that
  is earlier than the build date, which happens when the phone's date was set back
  for an install, the build date is used and a log line says so. A clock far in the
  future still fails with `X509_EXPIRED`.
- HTTP/1.1 GET (or any method with `request()`) with `Host`, `User-Agent: RetroTLS/<version>`, `Accept-Encoding:
  identity` and `Connection: close`. Follows up to 5 redirects (301/302/303/307/308;
  absolute, `//host` and relative `Location`; never down to `http://`). Handles
  `Content-Length`, chunked bodies, and bodies that end when the server closes.
- Progress callback, cancel, and error codes (below).

## Layout

```
core/rtls.h, rtls.c     portable client (no OS calls; I/O, clock, entropy and sink are callbacks)
core/rtls_ta.h          trust anchors interface (rtls_ta.c is generated into build/gen/)
tools/gen_ta.py         PEM -> BearSSL trust anchors as C arrays, plus the build date (python3)
tests/rtls_get.c        PC harness: POSIX sockets + CLI  rtls_get [-t DATE] [-c HOST] URL OUT
tests/run_pc.sh         PC test run (network needed)
symbian/src/retrotls.cpp  the Python module: worker thread, RConnection/RSocket, entropy, file sink
symbian/group, eabi     .mmp/bld.inf, .def (initretrotls frozen at ordinal 1)
test/pys60/retrotls_test.py  the phone test app (Python 2.2)
libc/                   the 5 C library functions BearSSL needs, for Symbian (no estlib)
third_party/bearssl/    BearSSL 0.6, unmodified (see third_party/README.md)
build.sh                everything: ./build.sh [all|bearssl|pc|core|pyd|sis]
dist/                   RetroTLS-test.sis, retrotls.pyd (FP1-linked, shipped), retrotls_fp2build.pyd
```

## Building

```sh
./build.sh          # bearssl (if missing), trust anchors, PC harness, rtlscore.lib, pyd (FP1+FP2), test SIS
./build.sh pc       # PC harness only
sh tests/run_pc.sh  # PC tests
```

The C code (BearSSL and the core) is compiled by `build.sh` with
`arm-none-symbianelf-gcc` into `bearssl.lib` and `rtlscore.lib` in each SDK's
`epoc32/release/armv5/urel`, because abld would compile `.c` files as C++. The
module goes through abld in a scratch copy per SDK (`build/fp1/pyd`, `build/fp2/pyd`).
The SIS carries the **FP1-linked** `retrotls.pyd`, since a binary linked against Symbian 9.2 also runs on
9.3. The FP1 build's E32 image is not compressed (130 KB), while the FP2 build is
deflate-compressed (78 KB). Both are in `dist/`. The SIS is made with Ensymble `py2sis`,
depends only on platform `0x101F7961` (checked by `tools/check_sis_platform.py`),
installs to C: and is self-signed with `test/pys60/cert/` (git-ignored).

## Python API (`retrotls.pyd`)

```python
import retrotls                      # from \sys\bin; or imp.load_dynamic("retrotls", "retrotls.pyd")
retrotls.set_log("E:\\retrotls_log.txt")     # optional: native log to a file
h = retrotls.start(url, path)        # or start(url, path, iap) to use that IAP without a prompt
while 1:
    state, done, total, err = retrotls.status(h)   # total = -1 when unknown
    if state >= retrotls.DONE: break
    e32.ao_sleep(0.2)                # retrotls.cancel(h) to stop
err, detail, http, redirects, message, host = retrotls.info(h)
retrotls.close(h)                    # frees the handle (returns 0 and cancels if still running)
retrotls.log(); retrotls.log_line(s); retrotls.version(); retrotls.shutdown()
```

- All calls return at once. Downloads run one at a time, in order, on a single
  native worker thread (64 KB stack, own heap up to 2 MB, priority EPriorityLess), which never
  calls into Python. Up to 8 handles exist at a time, and the oldest finished one is
  reused when they run out.
- States: `QUEUED 0, CONNECTING 1, TLS 2, WAITING 3, BODY 4, DONE 5, FAILED 6, CANCELLED 7`.
- The body is written to `path` (folders are created). On any failure the file is deleted, so
  partial files never stay behind.
- Network: the worker opens its own `RSocketServ` + `RConnection`. Without `iap`,
  `RConnection::Start()` uses the phone's default connection, so the usual
  access-point prompt appears when that is set to "Always ask". With `iap`
  (for example from `socket.select_access_point()`), it starts that IAP without a prompt. The
  connection stays up between downloads, and `shutdown()` ends it. A reused connection
  that fails DNS or connect is restarted once.
- Timeouts: DNS 40 s, TCP connect 40 s, each send/recv 60 s, connection start
  180 s. Cancel is checked every 250 ms.
- Entropy for BearSSL's HMAC-DRBG: everything below is hashed into a SHA-256 pool,
  and a fresh 32-byte seed is injected for every connection:
  - the random server (`RRandomSession`, the system CSPRNG)
  - `Math::Random()`, `User::FastCounter()`, `User::TickCount()` and `User::NTickCount()`
  - home and UTC `TTime`
  - HAL values (free RAM, machine UID, tick period, CPU speed, battery, display)
  - thread and process IDs, stack and heap addresses, free heap
  - jitter of 16 short sleeps
  - fast-counter stamps of every DNS, connect, start and socket completion

### Error codes (`err`, and `detail`)

| err | name | detail |
|---|---|---|
| 0 | ok | |
| -1 | E_URL | bad or non-https URL, or an unusable redirect |
| -2 | E_DNS | Symbian error |
| -3 | E_CONNECT | Symbian error |
| -4 | E_TLS | BearSSL error: 1-31 protocol, 32-63 certificate (54 expired, 56 wrong host, 62 unknown root), 256+n server sent alert n, 512+n we sent alert n |
| -5 | E_HTTP | final HTTP status (404 ...) |
| -6 | E_PROTO | malformed HTTP |
| -7 | E_REDIRECTS | more than 5 |
| -8 | E_IO | Symbian error of send/recv |
| -9 | E_WRITE | file error |
| -10 | E_CANCEL | |
| -11 | E_NOMEM | |
| -12 | E_TIMEOUT | |
| -13 | E_SHORT | closed before the whole body |
| -14 | E_NET | the connection (access point) could not be started, Symbian error |

`message` is readable, for example `TLS error 62 X509_NOT_TRUSTED (unknown root certificate) [host]`.

## PC test results (2026-11-29, this machine, `sh tests/run_pc.sh`)

```
PASS catalog.txt: 8993 bytes, first line: RETROSTORE 1 2026-11-29     (identical to curl's copy)
PASS RetroCamKey.sis: 13452 bytes, sha256 matches                       (cc0a3563...5511, via 302)
PASS chunked: 192419 bytes                                              (github.com HTML page)
PASS clock in 2010 -> build date used
PASS expired.badssl.com refused (code=-4 detail=54)
PASS untrusted-root.badssl.com refused (code=-4 detail=62)
PASS self-signed.badssl.com refused (code=-4 detail=62)
PASS wrong.host.badssl.com refused (code=-4 detail=56)
PASS SNI/name mismatch (github.io name, github.com server) refused (code=-4 detail=56)
PASS name mismatch via IP <github.com IP> refused (code=-4 detail=56)
PASS clock in 2040 (leaf expired) refused (code=-4 detail=54)
11 passed, 0 failed
```

Negotiated suites: `manojanasuri16.github.io` and `release-assets...`
ECDHE-RSA-CHACHA20-POLY1305 (ISRG Root X1 chain), `github.com`
ECDHE-ECDSA-CHACHA20-POLY1305 (Sectigo E46 / USERTrust ECC chain). The
`github.com` RSA chain (USERTrust RSA / Sectigo R46) is only chosen by GitHub when no ECDSA
suite is offered, so it has not been exercised. Client context: 42,912 bytes.

## Phone test

1. Install `dist/RetroTLS-test.sis` (needs Python for S60 1.4.5; installs to phone memory).
2. Start "RetroTLS test" and choose Options > Run tests (default connection, which may prompt
   for an access point) or Run with access point...
3. It downloads `catalog.txt` and `RetroCamKey.sis` (13452 bytes, through the GitHub
   302) to `E:\` (`C:\Data\` without a card), checks the sizes, then checks that
   `expired.badssl.com` and `wrong.host.badssl.com` are refused. The results show on screen.
   Everything, with the native log (connection, DNS, TLS suite, HTTP status, timings), goes to
   `E:\retrotls_log.txt`.

## RetroStore integration (planned, RetroStore is not changed yet)

RetroStore 0.6.0 (`retrostore/pys60/retrostore.py`) fetches `catalog.txt` and every
file through its relay over plain HTTP (`http_get`, `server() + "get?u=" + quote(url)`),
using PyS60 sockets and an access point picked with `socket.select_access_point()`.
With RetroTLS:

1. `try: import retrotls except: retrotls = None`. When it loads, use direct HTTPS
   and keep the relay as the fallback (no pyd, or a TLS error the relay could avoid).
2. `refresh()`: `retrotls.start("https://retrosym.github.io/RetroArchive/catalog.txt",
   CFG_DIR + "catalog.new", self.cfg["apid"])`, then poll with `e32.ao_sleep` and read the
   file. Passing the same `apid` RetroStore already chose (`setup_ap`) means no second prompt.
3. `fetch(e)`: `retrotls.start(e.url, path, apid)` (the catalogue URLs are already
   `https://github.com/.../releases/download/...`, and the 302 is followed natively), then poll
   `status()` to drive the existing `self.dl = (done, total)` / `redraw_page()` progress. The exit key
   calls `retrotls.cancel(h)`. Keep the existing `e.size` check and the `install(path)` step.
4. Show `info(h)[4]` (the message) in the "Failed:" status, and log `retrotls.log()`.
5. Packaging: only one package may own `\sys\bin\retrotls.pyd`. Either put the pyd in
   RetroStore's SIS (uninstall RetroTLS-test first), or, better if more apps will use it,
   ship a separate small "RetroTLS" library SIS (UID 0xE7A3D5F5 is reserved for that) and
   have the apps check for it at run time. Copy `retrotls.pyd` from `dist/` (FP1-linked,
   so it serves both the N82 and the N79).

## Risks for the phone test

- **Never run on hardware.** Socket, RConnection, thread and file code is compiled only.
  Possible problems: a crash in the worker thread (the module notices the thread died, logs
  the exit reason, fails the job and starts a new thread), a wrong
  RConnection behaviour on "Always ask", or `Close()` as the cancel for a pending
  `RConnection::Start` not working on this firmware.
- **Speed.** ECDHE P-256 and RSA-2048/4096 checks in software on a 369 MHz ARM11 (N79)
  should take well under a second each, but this has not been measured. ChaCha20 is the fastest
  bulk cipher BearSSL has on this CPU.
- **Memory.** About 43 KB of context plus a 16 KB write buffer on the worker's heap, and 64 KB of stack.
- **Clock.** UTC is taken from `TTime::UniversalTime()`. A wrong time-zone setting can move
  it by hours, which only matters within a day of a certificate's validity edges.
  A phone clock set before 2026-11-29 is handled (build date used).
- **Entropy.** If the random server is missing or refuses the session, only the local sources
  are used. They are weaker but still mixed. This is logged.
- **Paths.** `start()` takes byte strings. ASCII paths only.
- **Capabilities.** The pyd has LocalServices, NetworkServices, ReadUserData, WriteUserData,
  UserEnvironment and Location, so any self-signed app with those or fewer can load it.
  An app with more (for example SwEvent) cannot.
- **Root store.** Only the 6 roots above are trusted. A host that moves to another CA needs a
  rebuild (`tools/gen_ta.py`, then `./build.sh`).

## UIDs

`0xE7A3D5F3` = retrotls.pyd, `0xE7A3D5F4` = RetroTLS-test app and SIS,
`0xE7A3D5F5` = reserved for a standalone RetroTLS library SIS.

## Credit

If you build on this, a link back to this repository is appreciated.

## Licence

MIT, see `LICENSE` (own code). BearSSL is MIT, (c) 2016 Thomas Pornin,
`third_party/bearssl/LICENSE.txt`, unmodified. Both notices are packed into
the SIS as `LICENSE.txt`.
