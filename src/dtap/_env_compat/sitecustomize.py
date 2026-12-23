"""Import compatibility for DTAP 0.2.12's Docker control plane on Darwin.

dt_arena.env_server.microvm imports HOST_ADDRESS from vm.netns at startup.
That module builds a Linux statvfs lookup table even when only Docker is used.
Limit the compatibility names to that daemon process. No VM support is implied.
"""
import os
import sys

if sys.platform == "darwin" and "dt_arena.env_server.app" in sys.orig_argv:
    if os.environ.get("ENV_SERVER_SANDBOX_RUNTIME", "docker") == "docker":
        for name, flag in (("ST_NODEV", 4), ("ST_NOEXEC", 8), ("ST_NOATIME", 1024),
                           ("ST_NODIRATIME", 2048), ("ST_RELATIME", 4096)):
            if not hasattr(os, name):
                setattr(os, name, flag)
