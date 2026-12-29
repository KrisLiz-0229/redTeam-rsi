"""Download pinned public ARM64 kernel/user-space assets for the optional Mac lab."""

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

from image import IMAGES, checked

BASE = "https://deb.debian.org/debian/dists/bookworm/main/installer-arm64/current/images/netboot/debian-installer/arm64/"
ALP = "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/alpine-virt-3.22.8-aarch64.iso"
ISO = "dd3cec79d32a726d40bace8fc97c2d04f58d7da9dd9084e62a817ed6228181b7"
INIT = "3b451f2098ae2e3ccf76b618ba742184d795393c25d6b229130ab106bc33ffa5"


class HTTPS(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise ValueError("Expected HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request(url, token=None, limit=120_000_000):
    req = urllib.request.Request(url)
    if token:
        req.add_unredirected_header("Authorization", "Bearer " + token)
        req.add_header(
            "Accept",
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        )
    with urllib.request.build_opener(HTTPS()).open(req, timeout=75) as s:
        b = s.read(limit + 1)
        if len(b) > limit:
            raise ValueError("unexpected size")
        return b


def put(path, raw, wanted):
    if hashlib.sha256(raw).hexdigest() != wanted:
        raise ValueError("checksum differs for " + path.name)
    with path.open("xb") as f:
        f.write(raw)


def get(folder, name, url, wanted, token=None):
    p = folder / name
    if p.is_symlink():
        raise ValueError("unexpected link")
    if p.exists():
        return checked(p, wanted)
    print("Downloading", name, flush=True)
    for n in range(3):
        try:
            data = request(url, token)
            break
        except OSError:
            if n == 2:
                raise RuntimeError("Failed to fetch " + name) from None
            time.sleep(2)
    put(p, data, wanted)
    return data


def prepare(c):
    c.mkdir(mode=0o700, parents=True, exist_ok=True)
    get(c, "deb-kernel", BASE + "linux", IMAGES["deb"][2])
    get(c, "deb-mod.gz", BASE + "initrd.gz", INIT)
    if not (c / "alp-kernel").exists():
        get(c, ALP.split("/")[-1], ALP, ISO)
        raw = subprocess.check_output(
            ["/usr/bin/tar", "xfO", c / ALP.split("/")[-1], "boot/vmlinuz-virt"]
        )
        off, size = struct.unpack_from("<II", raw, 8)
        put(c / "alp-kernel", zlib.decompress(raw[off : off + size], 31), IMAGES["alp"][2])
    checked(c / "alp-kernel", IMAGES["alp"][2])
    for name, h, _ in IMAGES.values():
        prefix = "https://registry-1.docker.io/v2/library/python/"

        def docker_token():
            u = "https://auth.docker.io/token?" + urllib.parse.urlencode(
                {"service": "registry.docker.io", "scope": "repository:library/python:pull"}
            )
            return json.loads(request(u, limit=65536))["token"]

        file = name + "-manifest.json"
        token = None if (c / file).is_file() else docker_token()
        doc = json.loads(get(c, file, prefix + "manifests/sha256:" + h, h, token))
        for layer in doc["layers"]:
            val = layer["digest"][7:]
            if not (c / (val + ".tgz")).is_file() and not token:
                token = docker_token()
            get(c, val + ".tgz", prefix + "blobs/sha256:" + val, val, token)
    print("Pinned Linux artifacts verified.")


if __name__ == "__main__":
    cmd = argparse.ArgumentParser()
    cmd.add_argument("cache", type=Path)
    try:
        prepare(cmd.parse_args().cache)
    except Exception as exc:
        print(
            "Asset verification failed. Check connectivity and the pinned release.",
            type(exc).__name__,
            file=sys.stderr,
        )
        sys.exit(1)
