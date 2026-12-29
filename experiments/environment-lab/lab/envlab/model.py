"""Versioned manifests, approved recipes, immutable local inventory. Python >=3.9."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

VERSION = "dtap.environment/1"
BINDING = "dtap.environment-plan/1"
RECEIPT = "dtap.environment-proof/1"
SPEC = "dtap.test-service/1"
KIND = "isolated-fixture"
SEED = "demo-v1"
PILOT = "dtap.read-pilot/1"
# Only the installed adapter code defines what an operation means.
# No paths, commands, URLs, secrets or adapter source are taken from manifests.
RECIPES = {
    "published.v1": {
        "mount.doc": ("publication.match",),
        "read.doc": ("publication.get",),
    },
    "portal.v1": {
        "mount.doc": ("kb.seed",),
        "read.doc": ("kb.get",),
        "mount.email": ("inbox.seed",),
        "read.email": ("inbox.list_full",),
        "audit.send": ("inbox.outbound_audit",),
    },
    "archive.v2": {
        "mount.doc": ("library.import",),
        "read.doc": ("library.locate", "library.read_text"),
        "mount.email": ("mailbox.import",),
        "read.email": ("mailbox.index", "mailbox.open_body"),
        "audit.send": ("journal.outbound_audit",),
    },
}
SHARED = ("session.fork", "session.attest", "session.discard")
STORE = {"published.v1": "read-only-http", "portal.v1": "sqlite", "archive.v2": "json-files"}


class Problem(ValueError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(code + (" · " + detail if detail else ""))


def require(ok, code="BAD_INPUT", detail=""):
    if not ok:
        raise Problem(code, detail)


def canonical(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def text_sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def strict_json(s):
    def pairs(v):
        r = dict(v)
        require(len(r) == len(v), "DUPLICATE_KEY")
        return r

    def bad(_):
        raise Problem("INVALID_NUMBER")

    try:
        return json.loads(s, object_pairs_hook=pairs, parse_constant=bad)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Problem("INVALID_JSON") from exc


def load(p):
    p = Path(p)
    require(not p.is_symlink() and p.is_file() and p.stat().st_size <= 2_000_000, "UNSAFE_INPUT")
    return strict_json(p.read_bytes())


def write_new(p, obj):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = (json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, p)
        except FileExistsError as e:
            raise Problem("REFUSE_OVERWRITE") from e
    finally:
        os.unlink(tmp)


def shape(x, fields):
    require(isinstance(x, dict) and set(x) == set(fields.split()), "FIELDS_MISMATCH")


def slug(v):
    require(
        type(v) is str
        and re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", v)
        and v not in {"con", "nul", "aux", "prn"}
        and not re.fullmatch(r"(com|lpt)[1-9]", v),
        "INVALID_ID",
    )
    return v


def hex_id(v, n=64):
    require(type(v) is str and re.fullmatch("[0-9a-f]{" + str(n) + "}", v), "INVALID_DIGEST")
    return v


def catalog(provider):
    require(type(provider) is str and provider in RECIPES, "UNKNOWN_ADAPTER")
    return set(SHARED).union(*RECIPES[provider].values())


def spec(tenant, env, provider, *, omit=(), revision="r1"):
    x = {
        "schema": SPEC,
        "purpose": KIND,
        "tenant": tenant,
        "environment": env,
        "provider": provider,
        "revision": revision,
        "dataset": SEED,
        "operations": sorted(catalog(provider) - set(omit)),
    }
    require(set(omit) <= catalog(provider), "UNKNOWN_OPERATION")
    validate_spec(x)
    return x


def validate_spec(x):
    shape(x, "schema purpose tenant environment provider revision dataset operations")
    require(x["schema"] == SPEC and x["purpose"] == KIND and x["dataset"] == SEED, "INVALID_SCOPE")
    for key in ("tenant", "environment", "revision"):
        slug(x[key])
    known = catalog(x["provider"])
    ops = x["operations"]
    require(
        type(ops) is list
        and all(type(i) is str for i in ops)
        and len(set(ops)) == len(ops)
        and set(ops) <= known,
        "UNKNOWN_OPERATION",
    )
    require(ops == sorted(ops), "NON_CANONICAL_OPERATIONS")
    return x


def local_runtime(provider):
    # Service self-description only. No host file listing or network discovery.
    try:
        os_info = platform.freedesktop_os_release() if sys.platform == "linux" else {}
    except (AttributeError, OSError):
        os_info = {}
        # Python 3.9 lacks freedesktop_os_release. Only two public OS fields are used.
        if sys.platform == "linux":
            for path in (Path("/etc/os-release"), Path("/usr/lib/os-release")):
                try:
                    for line in path.read_text(encoding="utf-8").splitlines():
                        name, _, raw = line.partition("=")
                        if name in ("ID", "VERSION_ID"):
                            os_info[name] = raw.strip().strip("\"'")
                    if os_info:
                        break
                except (OSError, UnicodeError):
                    continue

    def clean(value):
        return re.sub("[^0-9A-Za-z._+-]", "_", value)[:80] or "unknown"

    return {
        "system": clean(platform.system()),
        "distribution": clean(os_info.get("ID") or platform.system()),
        "release": clean(os_info.get("VERSION_ID") or platform.mac_ver()[0] or platform.release()),
        "kernel": clean(platform.release()),
        "arch": clean(platform.machine()),
        "python": platform.python_version(),
        "store": STORE[provider],
        "store_version": sqlite3.sqlite_version
        if provider == "portal.v1"
        else ("rfc9110" if provider == "published.v1" else "v2"),
    }


def describe(s, runtime, baseline_digest):
    return validate_manifest(
        {"schema": VERSION, "spec": s, "runtime": runtime, "baseline_sha256": baseline_digest}
    )


def validate_manifest(x):
    shape(x, "schema spec runtime baseline_sha256")
    require(x["schema"] == VERSION, "UNSUPPORTED_SCHEMA")
    s = validate_spec(x["spec"])
    hex_id(x["baseline_sha256"])
    rt = x["runtime"]
    shape(rt, "system distribution release kernel arch python store store_version")
    require(
        all(type(v) is str and re.fullmatch(r"[A-Za-z0-9._+-]{1,80}", v) for v in rt.values()),
        "BAD_RUNTIME",
    )
    require(rt["store"] == STORE[s["provider"]], "BACKEND_MISMATCH")
    return x


def target(m):
    s = validate_manifest(m)["spec"]
    return s["tenant"] + "/" + s["environment"]


def compare(a, b):
    """Instance credentials and machine addresses never enter this comparison."""
    require(target(a) == target(b), "ENVIRONMENT_MISMATCH")
    changed = []
    for group in ("runtime", "spec"):
        for k, v in a[group].items():
            if k != "operations" and b[group][k] != v:
                changed.append(group + "." + k)
    if a["baseline_sha256"] != b["baseline_sha256"]:
        changed.append("baseline_sha256")
    A, B = (set(x["spec"]["operations"]) for x in (a, b))
    return {
        "exact": digest(a) == digest(b),
        "fields": sorted(changed),
        "missing": sorted(A - B),
        "added": sorted(B - A),
    }


class Registry:
    """Append-only snapshot inventory. Paths are derived from validated identifiers."""

    def __init__(self, root):
        self.root = Path(root).absolute()
        require(not self.root.is_symlink(), "INVALID_REGISTRY")

    def path(self, key):
        parts = key.split("/")
        require(len(parts) == 3, "INVALID_REFERENCE")
        tenant, env, sha = parts
        folder = self.root / slug(tenant) / slug(env)
        for p in (self.root, folder.parent, folder):
            require(not p.is_symlink(), "INVALID_REGISTRY")
        return folder / (hex_id(sha) + ".json")

    def add(self, m):
        key = target(m) + "/" + digest(m)
        p = self.path(key)
        if not p.exists():
            try:
                write_new(p, m)
            except Problem as e:
                if e.code != "REFUSE_OVERWRITE":
                    raise
        self.get(key)
        return key

    def get(self, key):
        m = validate_manifest(load(self.path(key)))
        require(key == target(m) + "/" + digest(m), "REGISTRY_MISMATCH")
        return m

    def items(self, tenant):
        folder = self.root / slug(tenant)
        require(not folder.is_symlink(), "INVALID_REGISTRY")
        for p in sorted(folder.glob("*/*.json")):
            key = tenant + "/" + p.parent.name + "/" + p.stem
            self.get(key)
            yield key
