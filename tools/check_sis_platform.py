#!/usr/bin/env python3
# RetroTLS: checks that a .sis depends on S60 3rd Edition as a whole
# (platform UID 0x101F7961 present, 0x1028315F absent) by inflating every
# zlib stream in the file. MIT licence.
import sys
import zlib

def streams(data):
    i = 0
    while True:
        i = data.find(b"\x78", i)
        if i < 0:
            return
        try:
            d = zlib.decompressobj()
            out = d.decompress(data[i:])
            if len(out) > 16:
                yield out
        except zlib.error:
            pass
        i += 1

def main(path):
    data = open(path, "rb").read()
    good = bad = False
    for s in streams(data):
        good |= b"\x61\x79\x1f\x10" in s
        bad |= b"\x5f\x31\x28\x10" in s
    print("%s: 0x101F7961 %s, 0x1028315F %s" % (path, "present" if good else "MISSING",
                                                "PRESENT" if bad else "absent"))
    return 0 if good and not bad else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
