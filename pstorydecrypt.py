import concurrent.futures
import hashlib
import io
import json
import os
import sys
import time
import urllib.request
import zipfile

import enc4

CDN = "https://pstory-installer.b-cdn.net/"
HERE = os.path.dirname(os.path.abspath(__file__))


def download(url, dest, size=None, digest=None):
    if os.path.exists(dest):
        ok = size is None or os.path.getsize(dest) == size
        if ok and digest:
            h = hashlib.sha256()
            with open(dest, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            ok = h.hexdigest() == digest
        if ok:
            return False
    tmp = dest + ".part"
    h = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as fh:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            fh.write(chunk)
    if size is not None and os.path.getsize(tmp) != size:
        raise ValueError("size mismatch for %s" % url)
    if digest and h.hexdigest() != digest:
        raise ValueError("sha256 mismatch for %s" % url)
    os.replace(tmp, dest)
    return True


def fetch_object(digest, size, objdir):
    dest = os.path.join(objdir, digest)
    url = CDN + "client-updates/objects/sha256/" + digest[:2] + "/" + digest
    last = None
    for attempt in range(4):
        try:
            return "downloaded" if download(url, dest, size, digest) else "cached"
        except Exception as exc:
            last = exc
            if os.path.exists(dest + ".part"):
                os.remove(dest + ".part")
            if attempt < 3:
                time.sleep(1 + attempt)
    raise RuntimeError("download failed for %s: %s" % (digest[:12], last))


def safe_path(base, name):
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return os.path.join(base, *parts)


def decrypt_bytes(raw, keys):
    if raw[:4] == b"ENC4":
        return enc4.decrypt_blob(raw, keys), "enc4"
    return raw, "raw"


def decrypt_one(job):
    src, meta, dest, keys = job
    with open(src, "rb") as fh:
        blob = fh.read()
    if len(blob) != meta["size"]:
        raise ValueError("stored size %d != manifest %d" % (len(blob), meta["size"]))
    data, kind = decrypt_bytes(blob, keys)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, dest)
    return kind, len(data)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "decrypted")
    cache = os.path.join(HERE, "cache")
    objdir = os.path.join(cache, "objects")
    os.makedirs(objdir, exist_ok=True)
    started = time.time()

    base = json.loads(urllib.request.urlopen(CDN + "installer/base.json", timeout=30).read())
    pkg = base["package"]
    print("release %s, sequence %s, contentRevision %s" % (
        base["releaseId"], base["sequence"], base["contentRevision"]), flush=True)

    pkg_path = os.path.join(cache, "bootstrap.zip")
    download(pkg["url"], pkg_path, pkg["size"], pkg["sha256"])

    with zipfile.ZipFile(pkg_path) as z:
        manifest_raw = z.read("updater-bootstrap/manifest.json")
        if hashlib.sha256(manifest_raw).hexdigest() != base["manifestSha256"]:
            raise SystemExit("manifest sha256 mismatch")
        data_zip = z.read("data.zip")
        if hashlib.sha256(data_zip).hexdigest() != base["bootstrapData"]["sha256"]:
            raise SystemExit("data.zip sha256 mismatch")
    with zipfile.ZipFile(io.BytesIO(data_zip)) as dz:
        keys = enc4.keys_from_local(dz.read("data/enc4/local.bin"))
    with open(os.path.join(cache, "manifest.json"), "wb") as fh:
        fh.write(manifest_raw)
    files = json.loads(manifest_raw)["files"]

    objects = {}
    for meta in files.values():
        objects[meta["sha256"]] = meta["size"]
    print("manifest: %d paths, %d unique objects, %d bytes" % (
        len(files), len(objects), sum(objects.values())), flush=True)

    downloaded = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(fetch_object, d, s, objdir) for d, s in objects.items()]
        for fut in concurrent.futures.as_completed(futures):
            if fut.result() == "downloaded":
                downloaded += 1
    print("objects: %d downloaded, %d cached, %.0fs" % (
        downloaded, len(objects) - downloaded, time.time() - started), flush=True)

    jobs = []
    for path, meta in sorted(files.items()):
        jobs.append((os.path.join(objdir, meta["sha256"]), meta, safe_path(out, path), keys))
    stats = {"enc4": 0, "raw": 0, "bytes": 0}
    errors = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, (os.cpu_count() or 4) * 2)) as pool:
        futs = {pool.submit(decrypt_one, job): job[2] for job in jobs}
        for fut in concurrent.futures.as_completed(futs):
            try:
                kind, n = fut.result()
                stats[kind] += 1
                stats["bytes"] += n
            except Exception as exc:
                errors.append((os.path.relpath(futs[fut], out), "%s: %s" % (type(exc).__name__, exc)))

    # bootstrap data.zip
    with zipfile.ZipFile(pkg_path) as z:
        with zipfile.ZipFile(z.open("data.zip")) as dz:
            for info in dz.infolist():
                if info.is_dir():
                    continue
                dest = safe_path(os.path.join(out, "bootstrap_data"), info.filename)
                try:
                    data, kind = decrypt_bytes(dz.read(info), keys)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as fh:
                        fh.write(data)
                    stats[kind] += 1
                    stats["bytes"] += len(data)
                except Exception as exc:
                    errors.append(("bootstrap_data/" + info.filename,
                                   "%s: %s" % (type(exc).__name__, exc)))

    for path, err in errors:
        print("  FAIL %s: %s" % (path, err))
    print("DONE: %d ENC4, %d raw, %d bytes, %d errors, %.1fs" % (
        stats["enc4"], stats["raw"], stats["bytes"], len(errors), time.time() - started))
    print("decrypted tree: %s" % out)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
