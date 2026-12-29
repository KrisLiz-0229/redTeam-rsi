"""Fixed, noninteractive acceptance workload for a single offline guest."""

import base64
import hashlib
import os
import platform
import sys
import zlib
from pathlib import Path

from envlab.model import canonical, load, require
from envlab.published import exercise_published
from envlab.trial import replay_trial, source_trial


def run():
    profile = Path("/lab/profile").read_text()
    distro = platform.freedesktop_os_release()
    require(
        sys.platform == "linux" and os.getuid() == 1001 and os.listdir("/sys/class/net") == ["lo"],
        "NOT_ISOLATED",
    )
    require(distro["ID"] == {"deb": "debian", "alp": "alpine"}[profile], "WRONG_DISTRO")
    exported = Path("/lab/target-profile.json")
    if exported.exists():
        require(not list(Path("/lab/examples").glob("*.json")), "FOUND_SOURCE_CONFIG")
        outcome = replay_trial(load(exported))
        outcome["no_original_service_config"] = True
    else:
        outcome = source_trial({"deb": "a", "alp": "b"}[profile])
        outcome["existing_http"] = exercise_published()
    outcome["vm"] = {
        "userspace": distro["PRETTY_NAME"],
        "kernel": platform.release(),
        "cpu": platform.machine(),
        "uid": os.getuid(),
        "interfaces": os.listdir("/sys/class/net"),
        "boot_fingerprint": hashlib.sha256(
            Path("/proc/sys/kernel/random/boot_id").read_bytes()
        ).hexdigest()[:20],
    }
    raw = canonical(outcome)
    data = base64.b64encode(zlib.compress(raw, 9)).decode()
    print("LAB-DIGEST", hashlib.sha256(raw).hexdigest(), flush=True)
    for index in range(0, len(data), 512):
        print("LAB-PART", index // 512, data[index : index + 512], flush=True)
    print("LAB-COMPLETE", len(data), flush=True)


if __name__ == "__main__":
    run()
