#!/usr/bin/env python3
# RetroTLS: turns PEM root certificates into BearSSL trust anchors (C arrays),
# like BearSSL's "brssl ta" but in plain Python 3 with no extra modules.
# Also records the build date (days since 1 Jan 0 AD, BearSSL's time base),
# which the core uses as the lowest certificate-check time.
#
#   python3 tools/gen_ta.py OUT.c [PEM ...]
#
# With no PEM arguments the default RetroTLS set from /etc/ssl/certs is used.
# MIT licence, see ../LICENSE.
import base64
import datetime
import hashlib
import sys

DEFAULT = [
    "/etc/ssl/certs/ISRG_Root_X1.pem",
    "/etc/ssl/certs/ISRG_Root_X2.pem",
    "/etc/ssl/certs/USERTrust_RSA_Certification_Authority.pem",
    "/etc/ssl/certs/USERTrust_ECC_Certification_Authority.pem",
    "/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_R46.pem",
    "/etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_E46.pem",
    # Google Trust Services (0.2.0): youtube.com, googlevideo.com, ytimg.com,
    # googleusercontent.com (RSA chain via WR2 -> R1, ECDSA via WE2 -> R4)
    "/etc/ssl/certs/GTS_Root_R1.pem",
    "/etc/ssl/certs/GTS_Root_R4.pem",
]

OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"
CURVES = {"1.2.840.10045.3.1.7": ("BR_EC_secp256r1", 65),
          "1.3.132.0.34": ("BR_EC_secp384r1", 97),
          "1.3.132.0.35": ("BR_EC_secp521r1", 133)}


def der_read(b, i):
    """One DER element at b[i:]: (tag, start of value, end of value)."""
    tag = b[i]
    i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise ValueError("bad DER length")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        raise ValueError("DER truncated")
    return tag, i, i + n


def der_children(b, start, end):
    out = []
    i = start
    while i < end:
        t, s, e = der_read(b, i)
        out.append((t, i, s, e))   # (tag, element start, value start, end)
        i = e
    return out


def oid_str(v):
    first = v[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    x = 0
    for c in v[1:]:
        x = (x << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(str(x))
            x = 0
    return ".".join(parts)


def der_time(b, t, s, e):
    txt = b[s:e].decode("ascii")
    if t == 0x17:   # UTCTime YYMMDDHHMMSSZ
        y = int(txt[:2])
        y += 2000 if y < 50 else 1900
        txt = str(y) + txt[2:]
    return datetime.datetime.strptime(txt[:14], "%Y%m%d%H%M%S")


def strip_int(v):
    v = bytes(v)
    while len(v) > 1 and v[0] == 0:
        v = v[1:]
    return v


def parse_cert(der):
    _, s, e = der_read(der, 0)
    tbs = der_children(der, s, e)[0]
    f = der_children(der, tbs[2], tbs[3])
    if f[0][0] == 0xA0:     # [0] version
        f = f[1:]
    # serial, sigalg, issuer, validity, subject, spki
    subj = f[4]
    dn = der[subj[1]:subj[3]]   # full Name encoding, outer SEQUENCE included
    val = der_children(der, f[3][2], f[3][3])
    nb = der_time(der, val[0][0], val[0][2], val[0][3])
    na = der_time(der, val[1][0], val[1][2], val[1][3])
    spki = der_children(der, f[5][2], f[5][3])
    alg = der_children(der, spki[0][2], spki[0][3])
    oid = oid_str(der[alg[0][2]:alg[0][3]])
    bits = der[spki[1][2]:spki[1][3]]
    if bits[0] != 0:
        raise ValueError("unused bits in key")
    key = bits[1:]
    cn = ""
    for rdn in der_children(der, subj[2], subj[3]):
        for atv in der_children(der, rdn[2], rdn[3]):
            p = der_children(der, atv[2], atv[3])
            if oid_str(der[p[0][2]:p[0][3]]) == "2.5.4.3":
                cn = der[p[1][2]:p[1][3]].decode("utf-8", "replace")
    if oid == OID_RSA:
        _, s2, e2 = der_read(key, 0)
        ne = der_children(key, s2, e2)
        n = strip_int(key[ne[0][2]:ne[0][3]])
        ex = strip_int(key[ne[1][2]:ne[1][3]])
        return {"cn": cn, "dn": dn, "type": "rsa", "n": n, "e": ex, "nb": nb, "na": na}
    if oid == OID_EC:
        coid = oid_str(der[alg[1][2]:alg[1][3]])
        if coid not in CURVES:
            raise ValueError("unsupported curve " + coid)
        curve, plen = CURVES[coid]
        if len(key) != plen or key[0] != 4:
            raise ValueError("unexpected EC point")
        return {"cn": cn, "dn": dn, "type": "ec", "curve": curve, "q": bytes(key),
                "nb": nb, "na": na}
    raise ValueError("unsupported key type " + oid)


def pem_to_der(path):
    txt = open(path).read()
    a = txt.index("-----BEGIN CERTIFICATE-----")
    b = txt.index("-----END CERTIFICATE-----")
    body = txt[a + len("-----BEGIN CERTIFICATE-----"):b]
    return base64.b64decode("".join(body.split()))


def c_bytes(name, data):
    out = ["static const unsigned char %s[%d] = {" % (name, len(data))]
    for i in range(0, len(data), 12):
        out.append("\t" + ", ".join("0x%02X" % c for c in data[i:i + 12]) + ",")
    out.append("};")
    return "\n".join(out)


def bearssl_days(d):
    # days since 1 January of year 0 (proleptic Gregorian, year 0 is a leap year)
    return d.toordinal() - 1 + 366


def main():
    if len(sys.argv) < 2:
        print("usage: gen_ta.py OUT.c [PEM ...]")
        return 2
    out = sys.argv[1]
    pems = sys.argv[2:] or DEFAULT
    today = datetime.datetime.now(datetime.timezone.utc).date()
    parts = ["/* Generated by tools/gen_ta.py on %s from:" % today.isoformat()]
    certs = []
    for p in pems:
        der = pem_to_der(p)
        c = parse_cert(der)
        c["sha256"] = hashlib.sha256(der).hexdigest()
        c["path"] = p
        certs.append(c)
        parts.append(" *   %s  %s  %s to %s  sha256 %s" % (
            p, c["cn"], c["nb"].date(), c["na"].date(), c["sha256"]))
    parts.append(" * Do not edit; run build.sh. */")
    parts.append('#include "rtls_ta.h"\n')
    tas = []
    for i, c in enumerate(certs):
        parts.append("/* %s */" % c["cn"])
        parts.append(c_bytes("TA%d_DN" % i, c["dn"]))
        if c["type"] == "rsa":
            parts.append(c_bytes("TA%d_RSA_N" % i, c["n"]))
            parts.append(c_bytes("TA%d_RSA_E" % i, c["e"]))
            tas.append("\t{ { (unsigned char *)TA%d_DN, sizeof TA%d_DN }, BR_X509_TA_CA,\n"
                       "\t  { BR_KEYTYPE_RSA, { .rsa = { (unsigned char *)TA%d_RSA_N, sizeof TA%d_RSA_N,\n"
                       "\t    (unsigned char *)TA%d_RSA_E, sizeof TA%d_RSA_E } } } }" % ((i,) * 6))
        else:
            parts.append(c_bytes("TA%d_EC_Q" % i, c["q"]))
            tas.append("\t{ { (unsigned char *)TA%d_DN, sizeof TA%d_DN }, BR_X509_TA_CA,\n"
                       "\t  { BR_KEYTYPE_EC, { .ec = { %s, (unsigned char *)TA%d_EC_Q, sizeof TA%d_EC_Q } } } }"
                       % (i, i, c["curve"], i, i))
        parts.append("")
    parts.append("const br_x509_trust_anchor rtls_tas[%d] = {" % len(certs))
    parts.append(",\n".join(tas))
    parts.append("};")
    parts.append("const size_t rtls_tas_num = %d;" % len(certs))
    parts.append("const char *const rtls_ta_names[%d] = {" % len(certs))
    parts.append(",\n".join('\t"%s"' % c["cn"].replace('"', "'") for c in certs))
    parts.append("};")
    parts.append("/* build date %s */" % today.isoformat())
    parts.append("const unsigned long rtls_build_days = %dUL;" % bearssl_days(today))
    parts.append('const char rtls_build_date[] = "%s";' % today.isoformat())
    open(out, "w").write("\n".join(parts) + "\n")
    for c in certs:
        print("  TA %-48s %s %s..%s" % (c["cn"], c["type"], c["nb"].date(), c["na"].date()))
    print("wrote %s: %d trust anchors, build date %s (day %d)"
          % (out, len(certs), today, bearssl_days(today)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
