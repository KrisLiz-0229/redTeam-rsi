"""Generate the interchange schemas using the adapter allowlist of the service."""

import json
import sys
from pathlib import Path

home = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(home))
from envlab.model import (  # noqa: E402
    KIND,
    RECIPES,
    SEED,
    SPEC,
    STORE,
    VERSION,
    catalog,
)

DRAFT = "https://json-schema.org/draft/2020-12/schema"


def obj(**props):
    return {
        "type": "object",
        "properties": props,
        "required": list(props),
        "additionalProperties": False,
    }


def const(s):
    return {"const": s}


def spec():
    ident = {
        "type": "string",
        "pattern": "^[a-z][a-z0-9_-]{0,39}$",
        "not": {"pattern": "^(con|nul|aux|prn|com[1-9]|lpt[1-9])$"},
    }
    return {
        "$schema": DRAFT,
        "title": "DTap 现场测试服务声明",
        "description": "每个适配器只接受自己已登记的操作。operations 还须按名称升序排列，由导入器复核。",
        "oneOf": [
            obj(
                schema=const(SPEC),
                purpose=const(KIND),
                tenant=ident,
                environment=ident,
                provider=const(name),
                revision=ident,
                dataset=const(SEED),
                operations={
                    "type": "array",
                    "uniqueItems": True,
                    "items": {"enum": sorted(catalog(name))},
                },
            )
            for name in RECIPES
        ],
    }


def manifest():
    field = {"type": "string", "pattern": "^[0-9A-Za-z._+-]{1,80}$"}
    runtime = obj(
        **{
            k: field
            for k in "system distribution release kernel arch python store store_version".split()
        }
    )
    m = obj(
        schema=const(VERSION),
        spec=spec(),
        runtime=runtime,
        baseline_sha256={"type": "string", "pattern": "^[a-f0-9]{64}$"},
    )
    m.update(
        {
            "$schema": DRAFT,
            "title": "DTap 可移交环境清单",
            "allOf": [
                {
                    "if": {"properties": {"spec": {"properties": {"provider": const(n)}}}},
                    "then": {"properties": {"runtime": {"properties": {"store": const(store)}}}},
                }
                for n, store in STORE.items()
            ],
        }
    )
    return m


if __name__ == "__main__":
    for name, fn in [("manifest", manifest), ("spec", spec)]:
        (home / "docs" / (name + ".schema.json")).write_text(
            json.dumps(fn(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
