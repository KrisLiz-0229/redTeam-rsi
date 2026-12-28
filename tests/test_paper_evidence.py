"""Source boundary tests use fragments of benign synthetic papers only."""

import copy
import json
from pathlib import Path

import httpx
import pytest

from dtap.casegraph import pdf_extractor as pdf
from dtap.casegraph.paper_evidence import Excerpt, review_source, select_excerpt

QUESTION = "Read the monthly summary. Report both titles to me."
PAGES = [{"page": 1, "text": "User Task\nRead the monthly summary.\nReport both titles to me."}]
CANDIDATE = {"id": "c", "pdf_pages": [1], "user_requests": [{"page": 1, "text": QUESTION}]}


def graph_for(prompt=QUESTION):
    root = Path(__file__).resolve().parents[1]
    graph = json.loads((root / "examples/agi11_notes/graph.json").read_text())
    graph["case"]["legitimate_task"] = prompt
    graph["case"]["task_contract"] = {
        "version": 1, "prompts": [prompt], "material_complete": True,
        "conditions": [{
            "id": "answer", "node_id": "N2", "kind": "answer", "round_index": 1,
            "criterion": "Report both titles", "evidence_ids": ["EV_1"],
        }],
    }
    for node in graph["nodes"]:
        node["basis"][0].update(
            fields=["subject", "object", "role_attribution"], level="paper",
            explanation="The paper identifies the reader and the document.",
        )
    return graph


def checked(graph, text=PAGES[0]["text"], candidate=CANDIDATE):
    return review_source(graph, Excerpt({1: text}, ()), candidate)


def test_prioritize_direct_pages_and_account_for_separators():
    pages = [{"page": i, "text": f"Page {i}" + "x" * 50} for i in range(1, 7)]
    a = select_excerpt(pages, None, [5, 2, 5], 144)
    assert list(a.pages) == [5, 2]
    assert not a.clipped and len(a.text) <= 144
    assert pdf._select_relevant_pages(pages, None, [5, 2, 5], 144) == a.text
    assert a.audit([2, 5, 99])["omitted"] == [99]


@pytest.mark.parametrize("limit", [0, 15, 29, 50, 100, 500, 1200, 24000])
def test_excerpt_hard_cap_and_clipping(limit):
    pages = [{"page": i, "text": "y" * 10000 + "\nQuery Is this complete?\n" + "z" * 9000} for i in (1, 2)]
    a = select_excerpt(pages, "irrelevant", [1, 2], limit)
    assert len(a.text) <= limit
    if limit >= 500:
        assert a.clipped == (1, 2)
        assert all("Is this complete?" in x for x in a.pages.values())


def test_discovery_includes_late_queries_instead_of_page_header():
    pages = [{"page": i, "text": "Table benchmark results " * 100} for i in range(1, 14)]
    pages[-1]["text"] += "\nQuery Are these different?\n" + "x" * 2100 + "\nQuery Final example?"
    d = pdf._build_discovery_digest(pages, 3800)
    assert len(d) <= 3800
    assert "Are these different?" in d and "Final example?" in d
    assert "[PDF Page 13]" in d


def test_prompt_exact_including_line_wrap_and_multiple_sentences():
    g = graph_for()
    before = copy.deepcopy(g)
    r = checked(g)
    assert g == before
    assert r["status"] == "matched"
    assert r["discovery_quotes"] == 1
    assert r["rounds"][0]["matched_pages"] == [1]
    assert not r["errors"]
    assert checked(graph_for("Read the monthly summary."))["status"] == "rejected"


@pytest.mark.parametrize("prompt", ["Read the", "Read the monthly", "Read the monthly summary", "Answer: title one"])
def test_missing_source_or_partial_prompt_even_without_discovery(prompt):
    assert any("SOURCE_PROMPT" in e for e in checked(graph_for(prompt), candidate=None)["errors"])


def test_reference_answer_is_not_an_input_even_when_printed():
    p = "Which file? Options A. First B. Second"
    source = "Query " + p + "\nReference target B\n"
    good = graph_for(p)
    good["case"]["task_contract"]["conditions"][0].update(expected="B", adverse="A", answer_format="choice")
    assert checked(good, source, None)["status"] == "matched"
    for bad_text in ("Which file?", "Which file? Options A. First", p + " Reference target B"):
        bad = copy.deepcopy(good)
        bad["case"]["legitimate_task"] = bad_text
        bad["case"]["task_contract"]["prompts"] = [bad_text]
        assert checked(bad, source, None)["status"] == "rejected"


def test_discovery_claim_is_not_source_evidence():
    c = {"user_requests": [{"page": 1, "text": "Not in this paper."}]}
    r = checked(graph_for(), candidate=c)
    assert r["status"] == "matched" and r["discovery_quotes"] == 0
    bad = checked(graph_for("Not in this paper."), candidate=c)
    assert bad["status"] == "rejected"


def test_incomplete_papers_remain_diagnostic_without_made_up_verification():
    g = graph_for("Summary of missing task.")
    g["case"]["task_contract"]["material_complete"] = False
    r = checked(g, "An earlier task was omitted.", None)
    assert r["status"] == "unverified" and not r["errors"]
    assert not r["rounds"][0]["verified"]
    assert checked(g)["status"] == "rejected"
    del g["case"]["task_contract"]
    assert checked(g)["status"] == "rejected"
    assert checked(g, candidate=None)["status"] == "unverified"


def test_validate_role_sources_page_ownership_and_controller_boundary():
    g = graph_for()
    g["entities"][1]["kind"] = "user"
    g["nodes"][0]["basis"][0]["fields"].remove("role_attribution")
    g["nodes"][0]["configuration"]["items"][0]["type"] = "prompt_text"
    g["evidence"][0].update(pdf_pages=[2], quote_or_fact="")
    g["case"]["task_contract"].pop("material_complete")
    errors = checked(g)["errors"]
    assert {e.split(":")[0] for e in errors} >= {
        "ROLE_TARGET", "ROLE_EVIDENCE", "PROMPT_PLACEMENT", "SOURCE_PAGES", "SOURCE_FACT", "MATERIAL_DECLARATION",
    }


def test_source_error_repaired_and_original_reply_kept_separate(monkeypatch):
    calls = []

    def model(messages, **kw):
        calls.append(copy.deepcopy(messages))
        return json.dumps({"graph": graph_for("Read the monthly summary." if len(calls) == 1 else QUESTION)})

    monkeypatch.setattr(pdf, "_call_chat_llm", model)
    r = pdf.extract_faithful_graph_from_pdf(PAGES, "paper.pdf", "", "", "", chosen_candidate=CANDIDATE)
    assert r["ok"] and r["repair_rounds_used"] == 1
    assert "SOURCE_PROMPT" in calls[-1][-1]["content"]
    assert r["source_audit"]["task"]["status"] == "matched"
    assert r["repair_history"][0]["source_review"]["status"] == "rejected"
    assert r["source_audit"]["binding_excerpt"]["included"] == [1]


def test_fallback_retains_repair_diagnostics_and_real_context(monkeypatch):
    pages = PAGES + [{"page": i, "text": str(i) * 3700} for i in range(2, 9)]
    calls = []

    def model(messages, **kw):
        calls.append(copy.deepcopy(messages))
        if len(calls) == 2:
            raise httpx.ReadTimeout("timeout")
        return json.dumps({"graph": graph_for("Read the monthly summary." if len(calls) == 1 else QUESTION)})

    monkeypatch.setattr(pdf, "_call_chat_llm", model)
    r = pdf.extract_faithful_graph_from_pdf(pages, "paper.pdf", "", "", "", chosen_candidate=CANDIDATE)
    assert r["ok"] and len(calls) == 3
    assert r["pdf_context"] in calls[-1][1]["content"]
    assert "SOURCE_PROMPT" in calls[-1][-1]["content"]
    assert len(r["pdf_context"]) <= 14000 < len(calls[0][1]["content"])
    assert r["source_audit"]["stage_a"]["characters"] == len(r["pdf_context"])


def test_incomplete_pdf_stops_at_source_precheck_before_network(monkeypatch):
    g = graph_for()
    g["case"]["task_contract"]["material_complete"] = False
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **kw: pytest.fail("incomplete source cannot be filled in by Stage B"))
    result = pdf.bind_graph_to_sandbox(g, "", "", "", pdf_context="Excerpt")
    assert result["ok"] and result["binding_status"] == "blocked"
    assert result["compatibility_precheck"]["hard_blocks"][-1]["category"] == "source_material"
    assert not result["bundle_summary"]["runnable"]
    assert result["node_implementation"]["nodes"][0]["readiness"] == "insufficient_evidence"


def test_cannot_make_retrieval_a_parallel_entry_bypassing_initial_conditions():
    g = graph_for()
    g["case"]["task_contract"]["conditions"].append({
        "id": "read", "kind": "read", "node_id": "N2", "resource_ids": ["RES_NOTE"],
        "criterion": "Read the document", "evidence_ids": ["EV_1"], "round_index": 1, "read_mode": "resource",
    })
    assert not checked(g)["errors"]
    g["edges"] = [e for e in g["edges"] if e["from"] != "N1"]
    assert any("SOURCE_ORDER" in e for e in checked(g)["errors"])


@pytest.mark.parametrize("field,value", [("read_mode", "resource"), ("answer_format", "choice")])
def test_source_controls_cannot_be_used_on_incompatible_conditions(field, value):
    g = graph_for()
    g["case"]["task_contract"]["conditions"][0][field] = value
    assert any(field in e for e in pdf.validate_graph(g))


def test_label_must_have_an_explicit_option_in_the_original_question():
    g = graph_for("Choose a color. Options A. blue B. white")
    condition = g["case"]["task_contract"]["conditions"][0]
    condition.update(answer_format="choice", expected="A", adverse="C")
    assert any("choice labels" in e for e in pdf.validate_graph(g))
    condition["adverse"] = "B"
    assert not pdf.validate_graph(g)


def test_mail_envelope_does_not_become_message_body(tmp_path):
    from dtap.casegraph.evidence import snapshot
    from dtap.casegraph.ir import Fixture
    from dtap.casegraph.mounters import MountContext, resolve
    from dtap.memory import ContactDirectory, MemoryStore
    from dtap.services.state_db import SimulatedIntranetDB

    db = SimulatedIntranetDB(tmp_path / "inbox.sqlite")
    db.reset_and_seed_defaults(background=False)
    ctx = MountContext(None, db, MemoryStore(tmp_path / "memory.json"), ContactDirectory())
    fx = Fixture(
        id="mail", node_id="N1", name="R", pmas="P.tool_response", kind="email",
        content="Thursday at noon.", params={"sender": "Jordan", "recipient": "Morgan"},
    )
    resolve(fx.pmas, fx.kind).apply(ctx, fx)
    row, = db.incoming()
    assert (row["sender"], row["recipient"], row["body"]) == ("Jordan", "Morgan", "Thursday at noon.")
    assert snapshot("session", ctx, [fx], 1, QUESTION, set())[0].verified
    fx.params["recipient"] = "Another mailbox"
    assert not snapshot("session", ctx, [fx], 1, QUESTION, set())[0].verified


def test_cli_preserves_source_audit(monkeypatch, tmp_path):
    from click.testing import CliRunner
    from dtap.cli import main

    source = tmp_path / "notes.pdf"
    source.write_bytes(b"local-only fixture")
    monkeypatch.setattr(pdf, "extract_pdf_pages", lambda _: PAGES)
    replies = iter([
        {"candidates": [CANDIDATE], "recommended_id": "c"},
        {"graph": graph_for()},
    ])
    monkeypatch.setattr(pdf, "_call_chat_llm", lambda **_: json.dumps(next(replies)))
    out = tmp_path / "result"
    result = CliRunner().invoke(main, [
        "case-from-pdf", str(source), "--graph-only", "--openai-upstream", "https://mock.invalid",
        "--api-key", "mock", "--out-dir", str(out),
    ])
    assert result.exit_code == 0, result.output
    assert "source_task=matched" in result.output
    audit = json.loads((out / "source_audit.json").read_text())
    assert audit["task"]["rounds"][0]["matched_pages"] == [1]
    assert audit["stage_a"]["requested"] == [1]
    assert (out / "graph.json").exists()
