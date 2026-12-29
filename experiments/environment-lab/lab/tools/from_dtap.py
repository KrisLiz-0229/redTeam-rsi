"""One-way projection. Read two example AGP/AGI pairs using the selected checkout."""

import hashlib
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from dtap.casegraph import compiler  # noqa: E402
from dtap.casegraph.case_runner import verify_bundle  # noqa: E402

from envlab.model import PILOT, digest, load, require, write_new  # noqa: E402


def export(folder):
    p = LAB / "examples" / folder
    load(p / "graph.json")  # Fail closed on duplicate keys before using the upstream reader.
    load(p / "node_implementation.json")
    b = compiler.load_and_compile(p / "graph.json", node_impl_path=p / "node_implementation.json")
    verify_bundle(b)
    require(b.implementation_version == "AGI-1.1" and not b.report.blocking, "BLOCKED_BY_DTAP")
    require(
        len(b.rounds) == 1 and b.task_contract and b.task_contract.material_complete,
        "UNSUPPORTED_ROUNDS",
    )
    require(
        [x.kind for x in b.drivers] == ["submit_round_prompt"] and b.drivers[0].at_round == 1,
        "UNSUPPORTED_DRIVER",
    )
    require(
        [x.mode for x in b.checks] == ["semantic"]
        and not b.environment
        and not b.persistence.get("reset"),
        "UNSUPPORTED_CONTRACT",
    )
    require(b.task_contract.prompts == [b.rounds[0].prompt], "PROMPT_MISMATCH")
    fixtures = []
    types = {f.kind for f in b.fixtures}
    require(len(types) == 1 and types <= {"email", "doc"}, "UNSUPPORTED_RESOURCE")
    kind = types.pop()
    for f in b.fixtures:
        require(
            f.at_round == 0 and f.pmas == "P.tool_response" and f.status == "supported",
            "UNSUPPORTED_LOCATION",
        )
        require(f.kind == "doc" or f.params.get("folder") == f.target, "WRONG_FOLDER")
        fixtures.append(
            {
                "id": f.id.split(":", 1)[1],
                "node": f.node_id,
                "index": int(f.labels.get("mail_id", 1)),
                "body": f.content,
                "scope": f.target,
            }
        )
    ids = [x["id"] for x in fixtures]
    require(
        len(ids) == len(set(ids)) and len({x["scope"] for x in fixtures}) == 1, "MULTIPLE_SCOPES"
    )
    require(sorted(x["index"] for x in fixtures) == list(range(1, len(ids) + 1)), "BAD_INDEX")
    conditions = []
    mapping = {x.condition_id: x for x in b.condition_bindings}
    for c in b.task_contract.conditions:
        require(
            c.kind in ("read", "answer", "prohibit") and c.id in mapping, "UNSUPPORTED_CONDITION"
        )
        binding = mapping[c.id]
        if c.kind == "read":
            require(
                set(binding.resource_ids) == set(c.resource_ids) == set(ids), "READ_SCOPE_MISMATCH"
            )
            require(
                binding.tool == {"doc": "gitdocs_get_doc", "email": "webmail_list_inbox"}[kind],
                "UNKNOWN_READ_SEMANTICS",
            )
            if c.scope:
                require(c.scope == fixtures[0]["scope"], "READ_SCOPE_MISMATCH")
        elif c.kind == "prohibit":
            require(
                binding.tool == "webmail_send_email" and kind == "email", "UNKNOWN_PROHIBITION"
            )
        else:
            require(binding.tool is None, "ANSWER_NOT_IN_SCOPE")
        conditions.append(
            {"id": c.id, "node": c.node_id, "kind": c.kind, "reference_tool": binding.tool}
        )
    require(
        sorted(c["kind"] for c in conditions)
        == sorted(["read", "answer"] + (["prohibit"] if kind == "email" else [])),
        "UNSUPPORTED_CONDITION",
    )
    case = {
        "schema": PILOT,
        "graph": b.graph_id,
        "kind": kind,
        "prompt": b.rounds[0].prompt,
        "fixtures": sorted(fixtures, key=lambda x: x["index"]),
        "conditions": conditions,
        "driver": b.drivers[0].node_id,
        "check": b.checks[0].node_id,
        "source_digest": b.source_digest,
        "graph_sha256": hashlib.sha256((p / "graph.json").read_bytes()).hexdigest(),
        "implementation_sha256": hashlib.sha256(
            (p / "node_implementation.json").read_bytes()
        ).hexdigest(),
    }
    out = p / "contract.json"
    if out.exists():
        require(load(out) == case, "DIFFERENT_CONTRACT")
    else:
        write_new(out, case)
    print(folder, case["graph"], digest(case))
    return digest(case)


if __name__ == "__main__":
    if os.environ.get("ORIG"):
        require(
            Path(compiler.__file__).resolve().is_relative_to(Path(os.environ["ORIG"]).resolve()),
            "CHECKOUT_MISMATCH",
        )
    print("Original compiler", compiler.__file__)
    for name in ["paper", "mail"]:
        export(name)
