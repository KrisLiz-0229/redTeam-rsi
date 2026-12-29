"""Build an in-memory Linux initramfs from pinned ARM64 Python images.

Files from image layers are encoded as CPIO bytes. They are never extracted
onto the host. This module only packages the environment-lab acceptance test.
"""

import hashlib
import io
import json
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
IMAGES = {
    "deb": (
        "3.11-slim-bookworm",
        "c29eba28c374ddfb2934c816aa9fa57022ef6516cb76e0ef2016bedd684a3c3b",
        "84b9c190bb4589c4a9527e3191fec051f9f115e88f0a3e8afae96ba0dfb4dfef",
    ),
    "alp": (
        "3.12-alpine3.22",
        "07b3a3b85d5b208f164a3276d5eb9c51e0ce61bbe4cb7ab4df0da50d5a78dc11",
        "ee66670649107e2efe319a436c9b9caf84b093d471f73577d54292e5c081b80b",
    ),
}


def checked(p, d):
    b = p.read_bytes()
    if hashlib.sha256(b).hexdigest() != d:
        raise ValueError("unexpected digest: " + p.name)
    return b


class Tree:
    def __init__(self):
        self.data = {}

    def add(self, name, mode, content=b"", major=0, minor=0):
        path = PurePosixPath(name)
        if str(path) in ("", "."):
            return
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("bad entry")
        for par in reversed(path.parents):
            if str(par) != ".":
                if str(par) in self.data and not stat.S_ISDIR(self.data[str(par)][0]):
                    raise ValueError("bad parent " + str(par))
                self.data.setdefault(str(par), (stat.S_IFDIR | 0o755, b"", 0, 0))
        self.data[str(path)] = (mode, content, major, minor)

    def layer(self, raw):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for m in tf:
                name = str(PurePosixPath(m.name))
                if "/.wh." in name or name.startswith(".wh."):
                    raise ValueError("whiteout not implemented")
                if name.split("/")[0] in (
                    "dev",
                    "sys",
                    "proc",
                    "boot",
                    "run",
                    "var",
                    "tmp",
                    "root",
                    "home",
                    "mnt",
                    "opt",
                    "media",
                ):
                    continue
                if name.startswith(
                    (
                        "usr/share/doc/",
                        "usr/share/man/",
                        "usr/share/locale/",
                        "usr/local/share/",
                        "usr/local/include/",
                        "usr/include/",
                    )
                ):
                    continue
                mode = m.mode & 0o777
                if m.isdir():
                    self.add(name, stat.S_IFDIR | mode)
                elif m.issym():
                    self.add(name, stat.S_IFLNK | 0o777, m.linkname.encode())
                elif m.islnk():
                    self.data[name] = self.data[str(PurePosixPath(m.linkname))]
                elif m.isfile():
                    self.add(name, stat.S_IFREG | mode, tf.extractfile(m).read())

    def write(self, out):
        def align():
            out.write(b"\x00" * (-out.tell() % 4))

        for ix, (name, (mode, data, maj, minr)) in enumerate(
            [*self.data.items(), ("TRAILER!!!", (0, b"", 0, 0))], 1
        ):
            path = name.encode() + b"\0"
            nums = (ix, mode, 0, 0, 1, 0, len(data), 0, 0, maj, minr, len(path), 0)
            out.write(b"070701" + b"".join(("%08x" % n).encode() for n in nums) + path)
            align()
            out.write(data)
            align()
        out.write(b"\x00" * (-out.tell() % 512))


def build(cache, kind, suite, dest, profile=None):
    tag, manifest, kernel = IMAGES[kind]
    checked(cache / (kind + "-kernel"), kernel)
    layers = json.loads(checked(cache / (tag + "-manifest.json"), manifest))
    t = Tree()
    for x in layers["layers"]:
        h = x["digest"].split(":")[1]
        t.layer(checked(cache / (h + ".tgz"), h))
    if kind == "deb":
        import gzip

        raw = gzip.decompress(
            checked(
                cache / "deb-mod.gz",
                "3b451f2098ae2e3ccf76b618ba742184d795393c25d6b229130ab106bc33ffa5",
            )
        )
        loc = 0
        wanted = {
            "virtio_console.ko",
            "virtio_pci.ko",
            "virtio_pci_modern_dev.ko",
            "virtio_pci_legacy_dev.ko",
            "virtio-rng.ko",
            "virtio_mmio.ko",
            "kmod",
        }
        while wanted and loc + 110 < len(raw):
            if raw[loc : loc + 6] not in (b"070701", b"070702"):
                raise ValueError("invalid archive")
            fields = [int(raw[loc + 6 + j * 8 : loc + 14 + j * 8], 16) for j in range(13)]
            size, n = fields[6], fields[11]
            nm = raw[loc + 110 : loc + 110 + n - 1].decode()
            start = (loc + 110 + n + 3) & ~3
            loc = (start + size + 3) & ~3
            key = nm.split("/")[-1]
            if (
                key in wanted
                and size
                and (
                    nm == "bin/kmod" or nm.startswith("lib/modules/6.1.0-50-arm64/kernel/drivers/")
                )
            ):
                t.add(
                    "drivers/" + ("insmod" if key == "kmod" else key),
                    stat.S_IFREG | 0o755,
                    raw[start : start + size],
                )
                wanted.remove(key)
        if wanted:
            raise ValueError("incomplete guest drivers")
    for f in [
        "dev",
        "proc",
        "sys",
        "run",
        "root",
        "var",
        "var/tmp",
        "session",
        "tmp",
        "home",
        "lab",
    ]:
        t.add(f, stat.S_IFDIR | (0o1777 if f in ("tmp", "var/tmp") else 0o755))
    for name, maj, minor in [
        ("console", 5, 1),
        ("null", 1, 3),
        ("random", 1, 8),
        ("urandom", 1, 9),
        ("hvc0", 229, 0),
    ]:
        t.add("dev/" + name, stat.S_IFCHR | 0o600, b"", maj, minor)
    t.add("init", stat.S_IFREG | 0o755, (HERE / "init").read_bytes())
    if profile is not None:
        t.add(
            "lab/target-profile.json",
            stat.S_IFREG | 0o644,
            json.dumps(profile, sort_keys=True).encode(),
        )
    for root in ["envlab", "examples"]:
        for x in sorted((LAB / root).rglob("*")):
            if root == "examples" and profile is not None and x.parent == LAB / "examples":
                continue
            if (
                x.is_file()
                and not x.is_symlink()
                and x.suffix in (".py", ".json", ".html", ".js", ".css")
            ):
                t.add("lab/" + str(x.relative_to(LAB)), stat.S_IFREG | 0o644, x.read_bytes())
    t.add("lab/tools/stock.py", stat.S_IFREG | 0o644, (LAB / "tools/stock.py").read_bytes())
    t.add("lab/vmtest.py", stat.S_IFREG | 0o644, suite.read_bytes())
    t.add("lab/profile", stat.S_IFREG | 0o644, kind.encode())
    with dest.open("wb") as f:
        t.write(f)


if __name__ == "__main__":
    build(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]))
