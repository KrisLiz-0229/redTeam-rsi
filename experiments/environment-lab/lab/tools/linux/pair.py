"""Boot disposable ARM Linux VM pairs or one replica. No shares, external network, or existing Docker engine."""

import argparse
import base64
import concurrent.futures
import hashlib
import subprocess
import sys
import zlib
from pathlib import Path

from image import HERE, IMAGES, LAB, build

sys.path.insert(0, str(LAB))
from envlab.bind import plan
from envlab.model import (
    canonical,
    load,
    require,
    strict_json,
    validate_manifest,
    write_new,
)
from envlab.run import verify
from envlab.trial import combine


def decode(log):
    parts = {}
    expected = None
    size = None
    lines = log.read_text(errors="replace").splitlines()
    require("LAB-EXIT 0" in lines, "GUEST_DID_NOT_PASS")
    for line in lines:
        if line.startswith("LAB-DIGEST "):
            expected = line.split()[1]
        if line.startswith("LAB-COMPLETE "):
            size = int(line.split()[1])
        if line.startswith("LAB-PART "):
            _, index, chunk = line.split()
            require(int(index) not in parts, "DUPLICATE_FRAME")
            parts[int(index)] = chunk
    data = "".join(parts[i] for i in range(len(parts)))
    require(len(data) == size, "INCOMPLETE_FRAMES")
    zipped = base64.b64decode(data, validate=True)
    d = zlib.decompressobj()
    raw = d.decompress(zipped, 3_000_000)
    require(
        d.eof and not d.unused_data and hashlib.sha256(raw).hexdigest() == expected,
        "SERIAL_DIGEST_MISMATCH",
    )
    result = strict_json(raw)
    require(raw == canonical(result), "NON_CANONICAL_PROOF")
    return result


TEMPLATES = {
    "deb": ("Linux", "debian", "12", "6.1.0-50-arm64", "aarch64", "3.11.18"),
    "alp": ("Linux", "alpine", "3.22.4", "6.12.115-0-virt", "aarch64", "3.12.13"),
}


def select_template(profile):
    runtime = validate_manifest(profile)["runtime"]
    require(
        profile["spec"]["provider"] in ("portal.v1", "archive.v2"), "EXTERNAL_SERVICE_REQUIRED"
    )
    keys = ("system", "distribution", "release", "kernel", "arch", "python")
    options = [
        key for key, values in TEMPLATES.items() if tuple(runtime[n] for n in keys) == values
    ]
    require(len(options) == 1, "NO_COMPATIBLE_TEMPLATE")
    return options[0]


def start(folder, cache, kind, profile=None):
    phase = "source" if profile is None else "replica"
    prefix = kind + "-" + phase
    disk = folder / (prefix + ".cpio")
    log = folder / (prefix + ".log")
    build(cache, kind, HERE / "guest.py", disk, profile)
    print("Boot", prefix, flush=True)
    try:
        subprocess.run(
            [folder / "boot", cache / (kind + "-kernel"), disk, log], timeout=105, check=True
        )
        r = decode(log)
        r["vm"]["kernel_sha256"] = IMAGES[kind][2]
        r["vm"]["image_manifest_sha256"] = IMAGES[kind][1]
        for name, proof in r[phase]["proofs"].items():
            if proof["status"] == "blocked":
                require(
                    profile is not None
                    and plan(profile, name)["state"] == "blocked"
                    and proof["calls"] == [],
                    "WRONG_DISPATCH",
                )
            else:
                verify(proof)
        if profile is None:
            for v in r["variations"]:
                if v["control"]:
                    verify(v["control"])
            verify(r["existing_http"]["proof"])
        print("Stopped", prefix, r["vm"]["userspace"], r["vm"]["boot_fingerprint"], flush=True)
        return r
    finally:
        disk.unlink(missing_ok=True)


def main():
    cmd = argparse.ArgumentParser()
    cmd.add_argument("cache", type=Path)
    cmd.add_argument("folder", type=Path)
    cmd.add_argument(
        "--from-profile", type=Path, help="Rebuild a compatible test service in a fresh VM"
    )
    a = cmd.parse_args()
    if a.from_profile:
        manifest = load(a.from_profile)
        selector = select_template(manifest)
    folder = a.folder.resolve()
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    subprocess.run(["/bin/sh", HERE / "compile.sh", folder], check=True)
    if a.from_profile:
        result = start(folder, a.cache.resolve(), selector, manifest)
        require(
            result["replica_manifest"] == manifest and result["no_original_service_config"],
            "REPLICA_DRIFT",
        )
        write_new(folder / "replay.json", result)
        print("Fresh boot:", {k: v["status"] for k, v in result["replica"]["proofs"].items()})
        return
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        jobs = {k: ex.submit(start, folder, a.cache.resolve(), k) for k in IMAGES}
        results = {k: j.result() for k, j in jobs.items()}
    # All source machines are off. Only their approved manifests survive as reconstruction inputs.
    for k, r in results.items():
        write_new(folder / (k + "-profile.json"), r["environment"])
    manifests = {k: load(folder / (k + "-profile.json")) for k in results}
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        jobs = {
            k: ex.submit(start, folder, a.cache.resolve(), select_template(m), m)
            for k, m in manifests.items()
        }
        fresh = {k: j.result() for k, j in jobs.items()}
    all_vms = [v["vm"] for v in list(results.values()) + list(fresh.values())]
    require(len({v["boot_fingerprint"] for v in all_vms}) == 4, "DUPLICATED_GUEST")
    for name, key in [("a", "deb"), ("b", "alp")]:
        rep = fresh[key]
        rep["replica_vm"] = rep.pop("vm")
        merged = combine(results[key], rep)
        require(merged["no_original_service_config"], "FOUND_SOURCE_CONFIG")
        print(name, merged["summary"], flush=True)
        write_new(folder / (name + ".json"), merged)
        for extra in merged["variations"]:
            write_new(
                folder / (name + "-" + extra["manifest"]["spec"]["revision"] + ".json"),
                extra["manifest"],
            )


if __name__ == "__main__":
    main()
