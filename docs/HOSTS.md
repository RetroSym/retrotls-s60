# TLS 1.2 host survey for the N79 RetroArchive / RetroCamKey downloader

Measured 2026-11-29 from this Linux machine (OpenSSL 3.6.5). The N79 root store and cipher support were NOT tested here; the root and cipher conclusions are about what the servers accept, not what the phone trusts.

## 1. Download redirect chains (`curl -sI -L`)

| URL | Hop | Status | Location |
|---|---|---|---|
| https://manojanasuri16.github.io/RetroArchive/catalog.txt | 1 (final) | 200 | none (served directly, `github.io`) |
| https://github.com/manojanasuri16/RetroCamKey/releases/download/v0.1.0/RetroCamKey.sis | 1 | 302 | `https://release-assets.githubusercontent.com/github-production-release-asset/1476355289/...?sp=r&...&sig=...&jwt=...` (signed, expires about 45 min after issue) |
| (same, after Location) | 2 (final) | 200 | none, `Content-Type: application/octet-stream`, `Content-Length: 13452` |

So the three hosts a client has to reach are `manojanasuri16.github.io`, `github.com` and `release-assets.githubusercontent.com`. The client must follow the 302 Location by itself, and the signed URL is short-lived, so it should be fetched right after the redirect.

## 2. TLS 1.2 acceptance, negotiated cipher, certificate chain

| Host | TLS 1.2 | Default negotiated cipher (`-tls1_2`, no -cipher) | Leaf cert key | Verify |
|---|---|---|---|---|
| manojanasuri16.github.io | accepted | ECDHE-RSA-CHACHA20-POLY1305 | RSA 2048 (`CN=*.github.io`) | 0 (ok) |
| github.com | accepted | ECDHE-ECDSA-AES128-GCM-SHA256 | ECDSA P-256 (`CN=github.com`) | 0 (ok) |
| release-assets.githubusercontent.com | accepted | ECDHE-RSA-CHACHA20-POLY1305 | RSA 2048 (same cert as manojanasuri16.github.io, `CN=*.github.io`, SANs include `*.githubusercontent.com`) | 0 (ok) |

### Chains as sent by the server

**manojanasuri16.github.io** (and **release-assets.githubusercontent.com**, identical cert), RSA path, 3 certs, 4130 bytes DER:
1. `CN=*.github.io`, issuer `C=US, O=Let's Encrypt, CN=YR1`, RSA 2048, DER 1355
2. `C=US, O=Let's Encrypt, CN=YR1`, issuer `C=US, O=ISRG, CN=Root YR`, RSA 2048, DER 1247
3. `C=US, O=ISRG, CN=Root YR`, issuer `C=US, O=Internet Security Research Group, CN=ISRG Root X1`, RSA 4096, DER 1528

Anchor: **ISRG Root X1**. Verified with ISRG Root X1 as the only trust anchor. It does NOT verify with USERTrust or Sectigo roots.

**github.com, ECDSA path** (chosen when the client offers ECDSA suites), 3 certs, 2725 bytes DER:
1. `CN=github.com`, issuer `Sectigo Public Server Authentication CA DV E36`, ECDSA P-256, DER 1016
2. `Sectigo Public Server Authentication CA DV E36`, issuer `Sectigo Public Server Authentication Root E46`, ECDSA P-384, DER 867
3. `Sectigo Public Server Authentication Root E46`, issuer `USERTrust ECC Certification Authority`, ECDSA P-384, DER 842

Anchor: **Sectigo Public Server Authentication Root E46** (self-signed, valid 2021-03-22 to 2046-03-21, ECDSA P-384). USERTrust ECC also verifies this chain.

**github.com, RSA path** (chosen when the client offers only ECDHE-RSA or AES128-GCM-SHA256 suites), 3 certs, 5102 bytes DER:
1. `CN=github.com`, issuer `Sectigo Public Server Authentication CA DV R36`, RSA 4096, DER 1797
2. `Sectigo Public Server Authentication CA DV R36`, issuer `Sectigo Public Server Authentication Root R46`, RSA 3072, DER 1616
3. `Sectigo Public Server Authentication Root R46`, issuer `USERTrust RSA Certification Authority`, RSA 4096, DER 1689

Anchor: **USERTrust RSA Certification Authority** (self-signed, valid 2010-02-01 to 2038-01-18, RSA 4096) or **Sectigo Public Server Authentication Root R46** (valid 2021-03-22 to 2046-03-21, RSA 4096). Either one verifies the chain. ISRG Root X1 does not.

## 3. Cipher suite acceptance (TLS 1.2, `-cipher` one at a time, SNI sent)

`Y` = handshake completed with that exact suite, `N` = server rejected it.

| Cipher | manojanasuri16.github.io | github.com | release-assets.githubusercontent.com |
|---|---|---|---|
| ECDHE-ECDSA-AES128-GCM-SHA256 | N | Y | N |
| ECDHE-RSA-AES128-GCM-SHA256 | Y | Y | Y |
| ECDHE-ECDSA-CHACHA20-POLY1305 | N | Y | N |
| ECDHE-RSA-CHACHA20-POLY1305 | Y | Y | Y |
| ECDHE-RSA-AES128-SHA256 | Y | Y | Y |
| AES128-GCM-SHA256 | Y | Y | Y |

The two Let's Encrypt-backed hosts have RSA certs only, so ECDSA suites fail there. GitHub has both ECDSA and RSA certs.

## 4. SNI

- Every host accepts the RSA suite `ECDHE-RSA-AES128-GCM-SHA256` with no SNI, and the handshake verifies. Without SNI, GitHub served its ECDSA certificate with the default cipher list, so GitHub picks the chain based on the client's suite list.
- SNI was not required to complete a handshake on these hosts, but the client should send it anyway, since these are shared front ends and the name is what matters for certificate matching. Hostname verification was not tested here (openssl `s_client` does not check it by default).

## 5. Curves (ECDHE, TLS 1.2)

- `manojanasuri16.github.io`: P-256, X25519 and P-384 all accepted with ECDHE-RSA-AES128-GCM-SHA256.
- `release-assets.githubusercontent.com`: P-256, X25519 and P-384 all accepted with ECDHE-RSA-AES128-GCM-SHA256.
- `github.com`: P-256 and X25519 accepted with ECDHE-RSA-AES128-GCM-SHA256; **P-384 rejected** (handshake failure, alert 40). Earlier, X25519 was rejected when the server picked the ECDSA chain, so ECDSA suites on github.com need P-256.

**P-256 is the only curve that works for every host and every suite.** X25519 is also fine with RSA suites, but do not rely on it.

## 6. Root CA files in the system store

All paths below are the symlinks in `/etc/ssl/certs`; the real files are under `/etc/ca-certificates/extracted/cadir/`.

| Root | File | Key | Valid | SHA-256 fingerprint |
|---|---|---|---|---|
| ISRG Root X1 | `/etc/ssl/certs/ISRG_Root_X1.pem` | RSA 4096 | 2015-06-04 to 2035-06-04 | 96:BC:EC:06:26:49:76:F3:74:60:77:9A:CF:28:C5:A7:CF:E8:A3:C0:AA:E1:1A:8F:FC:EE:05:C0:BD:DF:08:C6 |
| USERTrust RSA Certification Authority | `/etc/ssl/certs/USERTrust_RSA_Certification_Authority.pem` | RSA 4096 | 2010-02-01 to 2038-01-18 | not recorded |
| Sectigo Public Server Authentication Root R46 | `/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_R46.pem` | RSA 4096 | 2021-03-22 to 2046-03-21 | not recorded |
| USERTrust ECC Certification Authority | `/etc/ssl/certs/USERTrust_ECC_Certification_Authority.pem` | ECDSA P-384 | 2010-02-01 to 2038-01-18 | 4F:F4:60:D5:4B:9C:86:DA:BF:BC:FC:57:12:E0:40:0D:2B:ED:3F:BC:4D:4F:BD:AA:86:E0:6A:DC:D2:A9:AD:7A |
| Sectigo Public Server Authentication Root E46 | `/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_E46.pem` | ECDSA P-384 | 2021-03-22 to 2046-03-21 | C9:0F:26:F0:FB:1B:40:18:B2:22:27:51:9B:5C:A2:B5:3E:2C:A5:B3:BE:5C:F1:8E:FE:1B:EF:47:38:0C:53:83 |

Not in the store: Let's Encrypt `YR1` and `Root YR`. The server sends them, but they are not needed as anchors, since the chain verifies to ISRG Root X1.

## 7. Minimal sets

**Root CAs:** two roots are the minimum.
1. ISRG Root X1 (`/etc/ssl/certs/ISRG_Root_X1.pem`). Required for `manojanasuri16.github.io` and `release-assets.githubusercontent.com`, which have no other anchor.
2. One of: USERTrust RSA Certification Authority (`/etc/ssl/certs/USERTrust_RSA_Certification_Authority.pem`) or Sectigo Public Server Authentication Root R46 (`/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_R46.pem`). Needed for `github.com` on the RSA path. USERTrust RSA is the older root (2010), so it is more likely to be in an old device store. That is an inference, not tested on the N79.

If the client also offers ECDSA suites, `github.com` could use Sectigo E46 or USERTrust ECC instead. The minimal set above does not need them when only RSA suites are offered.

**Cipher suites:** `ECDHE-RSA-AES128-GCM-SHA256` alone works for all three hosts, so one suite is enough. The fallback suites that also work everywhere are `ECDHE-RSA-AES128-SHA256` and `AES128-GCM-SHA256` (the latter has no forward secrecy).

**Curve:** P-256 (secp256r1). Works for every host and every suite.

**Max certificate chain size:** 5102 bytes DER for the 3-cert RSA chain from `github.com` (leaf 1797 + intermediate 1616 + root 1689). The TLS Certificate message adds about 12 bytes of framing for 3 certs, so the handshake message is about 5114 bytes. The Let's Encrypt chains are 4130 bytes, and the github.com ECDSA chain is 2725 bytes.

## 8. Caveats

- The N79 root store and its TLS 1.2 cipher and curve support were not tested. The root list above assumes the device has no newer roots. Check which roots the phone actually has (ISRG Root X1 in particular) before relying on this.
- The tests used OpenSSL 3.6.5 on this machine. Those results only show what the servers accept.
- Redirect tokens in the `release-assets` Location are signed and short-lived. Re-run `curl -sI -L` for fresh URLs.
