"""Recreate both primary result files from the saved guest console records."""

import argparse
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "tools/linux")]
from image import IMAGES  # noqa: E402
from pair import decode, select_template  # noqa: E402

from envlab.model import digest, load, require  # noqa: E402
from envlab.review import review  # noqa: E402
from envlab.trial import combine  # noqa: E402


def verify_all(d):
    checked = review(d)
    boots = []
    for name, k in (("a", "deb"), ("b", "alp")):

        def read(p):
            r = decode(p)
            vm = r["vm"]
            vm["kernel_sha256"] = IMAGES[k][2]
            vm["image_manifest_sha256"] = IMAGES[k][1]
            boots.append(vm["boot_fingerprint"])
            return r

        src = read(d / (k + "-source.log"))
        require(select_template(src["environment"]) == k, "TEMPLATE_MISMATCH")
        require(src["environment"] == load(d / (k + "-profile.json")), "PROFILE_MISMATCH")
        for variation in src["variations"]:
            v = variation["manifest"]
            require(
                load(d / (name + "-" + v["spec"]["revision"] + ".json")) == v, "VARIANT_MISMATCH"
            )
        rep = read(d / (k + "-replica.log"))
        rep["replica_vm"] = rep.pop("vm")
        require(digest(combine(src, rep)) == digest(load(d / (name + ".json"))), "SERIAL_MISMATCH")
        if name == "b":
            extra = read(d / "restricted" / "alp-replica.log")
            require(digest(extra) == digest(checked["restricted"]), "SERIAL_MISMATCH")
    require(len(set(boots)) == 5, "DUPLICATED_GUEST")
    return {
        "distinct_boot_records": len(set(boots)),
        "serial_round_trip": True,
        "counts": checked["totals"],
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    print(verify_all(ap.parse_args().folder))
