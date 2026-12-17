import array
import collections
import hashlib
import json
import os
import struct
import sys
import time

import zstandard

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ob_sim  # noqa: E402

OB_SIG = 0x4B1E2C87
DAT_SIG = 0x4B1E2CAA
LAST = ob_sim.LAST
SPRITE_CAP = ob_sim.DATA_SIZE
MIN_ID = {"item": 100, "outfit": 1, "effect": 1, "missile": 1}
CUSTOM = {0x67: 0}                                      # PStory custom, payload-free


def decode_otz3(blob):
    if blob[:4] != b"OTZ3":
        raise ValueError("not OTZ3: %r" % blob[:4])
    sig, count, first_id, total = struct.unpack_from("<IIII", blob, 4)
    b0_dec, b0_comp = struct.unpack_from("<II", blob, 20)
    dec = zstandard.ZstdDecompressor()
    out = bytearray()
    pos = 28
    first = True
    while pos < len(blob):
        if first:
            dsize, csize = b0_dec, b0_comp
            first = False
        else:
            dsize, csize = struct.unpack_from("<II", blob, pos)
            pos += 8
        chunk = blob[pos:pos + csize]
        pos += csize
        data = dec.decompressobj().decompress(chunk)
        if len(data) != dsize:
            raise ValueError("block size %d != declared %d" % (len(data), dsize))
        out += data
    if len(out) != total - 16:
        raise ValueError("decoded %d, expected %d (total-16)" % (len(out), total - 16))
    return sig, count, first_id, bytes(out)


def iter_sprites(decoded, count):
    pos = 0
    n = len(decoded)
    for _ in range(count):
        size = struct.unpack_from("<H", decoded, pos)[0]
        pos += 2
        if pos + size > n:
            raise ValueError("record overruns part")
        yield size, decoded[pos:pos + size]
        pos += size
    if pos != n:
        raise ValueError("part stream not fully consumed: %d of %d" % (pos, n))


def build_spr(parts_dir, out_path):
    pj = json.load(open(os.path.join(parts_dir, "Tibia.parts.json"), encoding="utf-8"))
    parts = pj["parts"]
    total = sum(p["count"] for p in parts)
    offsets = array.array("I", bytes(4 * total))
    idx = 0
    with open(out_path, "wb") as out:
        out.write(struct.pack("<II", OB_SIG, total))
        out.write(b"\x00" * (4 * total))
        for n, p in enumerate(parts, 1):
            with open(os.path.join(parts_dir, p["file"]), "rb") as fh:
                blob = fh.read()
            if hashlib.sha256(blob).hexdigest() != p["sha256"]:
                raise ValueError("%s: OTZ3 sha256 mismatch" % p["file"])
            sig, count, first, dec = decode_otz3(blob)
            if (sig, count, first) != (pj["outputSignature"], p["count"], p["startSpriteId"]):
                raise ValueError("%s: header mismatch" % p["file"])
            if len(dec) != p["decodedSize"] - 16:
                raise ValueError("%s: decoded size mismatch" % p["file"])
            for size, payload in iter_sprites(dec, count):
                if size == 0:
                    idx += 1
                    continue
                if payload[0] != 1:
                    raise ValueError("sprite %d: flag %#x" % (idx, payload[0]))
                rle = payload[1:]
                if len(rle) > 0xFFFF:
                    raise ValueError("sprite %d: rle too long" % idx)
                offsets[idx] = out.tell()
                idx += 1
                out.write(b"\x00\x00\x00")
                out.write(struct.pack("<H", len(rle)))
                out.write(rle)
            if n % 10 == 0 or n == len(parts):
                print("  spr %d/%d parts, %d sprites" % (n, len(parts), idx), flush=True)
        if idx != total:
            raise ValueError("wrote %d sprites, expected %d" % (idx, total))
        out.seek(8)
        offsets.tofile(out)
    return len(parts), total


def read_record(d, p, cat, tid, fg):
    n = len(d)
    flags, payload, foff = [], [], []
    while True:
        if p >= n:
            raise SystemExit("EOF in flags of %s %d @%#x" % (cat, tid, p))
        f = d[p]
        if f == LAST:
            p += 1
            break
        if f in ob_sim.PAYLOAD:
            size = ob_sim.PAYLOAD[f]
        elif f in CUSTOM:
            size = CUSTOM[f]
        else:
            raise SystemExit("unexpected flag %#04x in %s %d @%#x" % (f, cat, tid, p))
        flags.append(f)
        foff.append(p)
        payload.append(d[p + 1:p + 1 + size])
        p += 1 + size

    groups = []
    gcount = d[p] if fg else 1
    p += fg
    for _ in range(gcount):
        gtype = d[p] if fg else None
        p += fg
        w, h = d[p], d[p + 1]
        p += 2
        exact = None
        if w > 1 or h > 1:
            exact = d[p]
            p += 1
        layers, px, py, pz, frames = d[p:p + 5]
        p += 5
        head6, durs = b"", b""
        if frames > 1:
            head6 = d[p:p + 6]
            durs = d[p + 6:p + 6 + 8 * frames]
            p += 6 + 8 * frames
        total = w * h * layers * px * py * pz * frames
        ids = d[p:p + 4 * total]
        p += 4 * total
        if p > n:
            raise SystemExit("overrun at %s %d" % (cat, tid))
        groups.append(dict(gtype=gtype, w=w, h=h, exact=exact, layers=layers,
                           px=px, py=py, pz=pz, frames=frames, head6=head6,
                           durs=durs, ids=ids, total=total))
    return dict(flags=flags, payload=payload, foff=foff,
                gcount=gcount, groups=groups), p


def write_record(rec, stats, cat, tid):
    out = bytearray()
    for f, pay in zip(rec["flags"], rec["payload"]):
        if f in CUSTOM:
            stats["dropped"][f] += 1
            continue
        out.append(f)
        out.extend(pay)
    out.append(LAST)
    if rec["gcount"] != 1 or rec["groups"][0]["gtype"] is not None:
        out.append(rec["gcount"])
    for g in rec["groups"]:
        if g["gtype"] is not None:
            out.append(g["gtype"])
        w, h, layers, px, py, pz, frames = (g["w"], g["h"], g["layers"],
                                            g["px"], g["py"], g["pz"], g["frames"])
        ids, durs, head6 = g["ids"], g["durs"], g["head6"]
        total = g["total"]
        if total > SPRITE_CAP:
            per_frame = w * h * layers * px * py * pz
            new_frames = max(1, SPRITE_CAP // per_frame)
            if new_frames < frames:
                stats["clamped"].append((cat, tid, frames, new_frames, total,
                                         new_frames * per_frame))
                frames = new_frames
                durs = durs[:8 * frames]
                ids = ids[:4 * frames * per_frame]
                total = frames * per_frame
        out.append(w)
        out.append(h)
        if w > 1 or h > 1:
            out.append(g["exact"])
        out.extend(bytes([layers, px, py, pz, frames]))
        if frames > 1:
            out.extend(head6)
            out.extend(durs)
        out.extend(ids)
    return bytes(out)


def normalize_dat(src_path, dst_path):
    d = open(src_path, "rb").read()
    if struct.unpack_from("<I", d, 0)[0] != DAT_SIG:
        raise SystemExit("not an 8.54 dat: signature %#010x"
                         % struct.unpack_from("<I", d, 0)[0])
    items, outfits, effects, missiles = struct.unpack_from("<4H", d, 4)
    stats = {"records": 0, "dropped": collections.Counter(), "clamped": [],
             "ok": 0, "bad": 0}
    out = bytearray(d[0:12])
    p = 12
    for cat, max_id in (("item", items), ("outfit", outfits),
                        ("effect", effects), ("missile", missiles)):
        fg = cat == "outfit"
        for tid in range(MIN_ID[cat], max_id + 1):
            start = p
            rec, p = read_record(d, p, cat, tid, fg)
            stats["records"] += 1
            body = write_record(rec, stats, cat, tid)
            out.extend(body)
            if not any(c[0] == cat and c[1] == tid for c in stats["clamped"]):
                exp = bytearray(d[start:p])
                for f, off in zip(rec["flags"], rec["foff"]):
                    if f in CUSTOM:
                        del exp[off - start]
                if bytes(out[-len(body):]) == bytes(exp):
                    stats["ok"] += 1
                else:
                    stats["bad"] += 1
    if p != len(d) or stats["bad"]:
        raise SystemExit("refusing to write: dat self-check failed")
    with open(dst_path, "wb") as fh:
        fh.write(bytes(out))
    print("dat: %d records, dropped %s, %d byte-identical, %d clamped, %s -> %s B (%+d)" % (
        stats["records"],
        ", ".join("%#04x x%d" % (k, v) for k, v in stats["dropped"].items()) or "nothing",
        stats["ok"], len(stats["clamped"]), f"{len(d):,}", f"{len(out):,}", len(out) - len(d)))
    for c in stats["clamped"]:
        print("     %s %d: frames %d -> %d (%s -> %s sprites)" % (
            c[0], c[1], c[2], c[3], f"{c[4]:,}", f"{c[5]:,}"))


def main():
    args = sys.argv[1:]
    root = args[0] if args else os.path.join(HERE, "decrypted")
    out = args[1] if len(args) > 1 else os.path.join(HERE, "objectbuilder")
    os.makedirs(out, exist_ok=True)
    things = os.path.join(root, "data", "things")
    started = time.time()

    spr = os.path.join(out, "Tibia.spr")
    nparts, nspr = build_spr(os.path.join(things, "parts"), spr)
    print("spr: %d parts, %d sprites, %s B, %.0fs" % (
        nparts, nspr, f"{os.path.getsize(spr):,}", time.time() - started))

    dat = os.path.join(out, "Tibia.dat")
    normalize_dat(os.path.join(things, "854", "Tibia.dat"), dat)

    otfi = open(os.path.join(things, "854", "Tibia.otfi"), "rb").read()
    for name in ("Tibia.otfi", "things.otfi"):
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(otfi)

    try:
        _, ntypes, size = ob_sim.load(dat, extended=True, improved=True, groups=True)
    except ob_sim.OBError as exc:
        raise SystemExit("ob_sim rejected output: %s" % exc)
    print("ob_sim: OK %s bytes consumed, 0 left over, %d thing types" % (
        f"{size:,}", ntypes))
    print("wrote %s (%.0fs)" % (out, time.time() - started))
    return 0


if __name__ == "__main__":
    sys.exit(main())
