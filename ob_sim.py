import sys, struct

LAST = 0xFF
DATA_SIZE = 4096        # SpriteExtent.DEFAULT_DATA_SIZE

# 8.54 MetadataFlags4: flag -> payload bytes
PAYLOAD = {f: 0 for f in (*range(0x21), 0x24, 0x25, 0x27)}
PAYLOAD.update({
    0x00: 2,   # isGround          groundSpeed u16
    0x09: 2,   # writable          maxReadWriteChars u16
    0x0A: 2,   # writableOnce      maxReadChars u16
    0x16: 4,   # hasLight          level u16 + colour u16
    0x19: 4,   # hasOffset         offsetX i16 + offsetY i16
    0x1A: 2,   # hasElevation      u16
    0x1D: 2,   # miniMap           colour u16
    0x1E: 2,   # isLensHelp        u16
    0x27: 16,  # hasBones          4 * (i16, i16)
})

CATS = [("Item", 100, 0), ("Outfit", 1, 1), ("Effect", 1, 2), ("Missile", 1, 3)]


class OBError(Exception):
    pass


def load(path, extended=True, improved=True, groups=True):
    d = open(path, "rb").read()
    n = len(d)
    counts = struct.unpack_from("<4H", d, 4)
    p = 12
    ntypes = 0
    for cat, min_id, ci in CATS:
        max_id = counts[ci]
        fg = groups and cat == "Outfit"
        for tid in range(min_id, max_id + 1):
            flags = []
            while True:
                if p >= n:
                    raise OBError("EOF while reading flags of %s %d" % (cat, tid))
                prev = flags[-1] if flags else 0
                f = d[p]
                p += 1
                if f == LAST:
                    break
                if f not in PAYLOAD:
                    raise OBError("Unknown flag. flag=%#x, previous=%#x, category=%s, id=%d"
                                  % (f, prev, cat, tid))
                flags.append(f)
                p += PAYLOAD[f]
            gcount = d[p] if fg else 1
            p += fg
            for _ in range(gcount):
                p += fg                          # frame group type
                w, h = d[p], d[p + 1]
                p += 2
                if w > 1 or h > 1:
                    p += 1                       # exactSize
                layers, px, py, pz, frames = d[p:p + 5]
                p += 5
                if frames > 1 and improved:
                    p += 6 + 8 * frames
                total = w * h * layers * px * py * pz * frames
                if total > DATA_SIZE:
                    raise OBError("A thing type has more than %d sprites. (%s %d, %d sprites)"
                                  % (DATA_SIZE, cat, tid, total))
                p += total * (4 if extended else 2)
                if p > n:
                    raise OBError("overrun reading %s %d" % (cat, tid))
            ntypes += 1
    left = n - p
    if left != 0:
        raise OBError("An unknown error occurred while reading the file '*.dat' "
                      "(%d bytes left)" % left)
    return counts, ntypes, n


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    opts = {"extended": True, "improved": True, "groups": True}
    for a in sys.argv[1:]:
        if a.startswith("--"):
            k, v = a[2:].split("=", 1) if "=" in a else (a[2:], "1")
            opts[k] = v not in ("0", "false", "False")
    path = args[0] if args else "Tibia.dat"
    print(f"file     {path}")
    print(f"features extended={opts['extended']} improvedAnimations={opts['improved']} "
          f"frameGroups={opts['groups']}")
    try:
        counts, ntypes, size = load(path, opts["extended"], opts["improved"], opts["groups"])
    except OBError as e:
        print(f"FAILED   {e}")
        return 1
    print(f"OK       {size:,} bytes consumed, 0 left over")
    print(f"loaded   {ntypes:,} thing types")
    print(f"counts   items<={counts[0]:,} outfits<={counts[1]:,} "
          f"effects<={counts[2]:,} missiles<={counts[3]:,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
