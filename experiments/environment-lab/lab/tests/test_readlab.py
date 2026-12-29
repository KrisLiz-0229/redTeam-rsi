from __future__ import annotations

import copy
import json
import os
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from envlab.bind import CASES, plan, read_case, validate_plan
from envlab.model import (
    Problem,
    Registry,
    compare,
    load,
    spec,
    strict_json,
    validate_spec,
    write_new,
)
from envlab.published import exercise_published
from envlab.run import execute, verify
from envlab.service import Client, Service
from envlab.trial import ROOT, process


def inputs(name):
    return load(ROOT / "examples" / (name + ".json"))


class Contracts(unittest.TestCase):
    def test_duplicate_key(self):
        with self.assertRaisesRegex(Problem, "DUPLICATE_KEY"):
            strict_json('{"id":"1","id":"2"}')

    def test_non_finite(self):
        with self.assertRaisesRegex(Problem, "INVALID_NUMBER"):
            strict_json('{"n":NaN}')

    def test_unsupported_service(self):
        with self.assertRaises(Problem):
            spec("demo", "qa", "shell")

    def test_extra_fields(self):
        for field in ("url", "command", "path", "data", "password", "token"):
            with self.subTest(field=field), self.assertRaisesRegex(Problem, "FIELDS_MISMATCH"):
                validate_spec({**inputs("a"), field: "not-read"})

    def test_unknown_role_and_untrusted_scope(self):
        s = inputs("a")
        for update in [
            dict(operations=["unknown"]),
            dict(purpose="production"),
            dict(operations=["kb.get", "kb.get"]),
            dict(dataset="raw"),
        ]:
            with self.subTest(update=update), self.assertRaises(Problem):
                validate_spec({**s, **update})

    def test_id_is_not_a_path(self):
        for bad in (
            "..",
            "/tmp",
            "a/b",
            "a\\b",
            ".git",
            "ß",
            "current.json",
            "con",
            "com1",
            "x\n",
            "x" * 50,
            123,
        ):
            with self.subTest(bad=bad), self.assertRaises(Problem):
                spec(bad, "uat", "archive.v2")

    def test_no_implicit_desktop(self):
        with self.assertRaisesRegex(Problem, "UNKNOWN_CASE"):
            read_case("../other")

    def test_graph_sources(self):
        self.assertEqual(read_case("paper")["graph"], "SQUADRUN_FIG1_Q1")
        self.assertEqual([row["index"] for row in read_case("mail")["fixtures"]], [1, 2])

    def test_unknown_omission(self):
        with self.assertRaisesRegex(Problem, "UNKNOWN_OPERATION"):
            spec("foo", "qa", "portal.v1", omit=["test"])


class Inventory(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.r = Registry(self.root)
        with Service(inputs("b")) as s:
            self.m = s.client().describe()

    def test_import_versions_not_overwritten(self):
        k = self.r.add(self.m)
        self.assertEqual(k, self.r.add(self.m))
        x = copy.deepcopy(self.m)
        x["spec"]["revision"] = "r2"
        self.assertNotEqual(k, self.r.add(x))
        self.assertEqual(len(list(self.r.items("demo-b"))), 2)
        self.assertEqual(self.r.get(k), self.m)

    def test_unknown_secrets_and_invalid_manifest_rejected(self):
        for k, v in [
            ("runtime", {"private": "x"}),
            ("schema", "no"),
            ("baseline_sha256", "0"),
            ("token", "x"),
        ]:
            with self.subTest(k=k), self.assertRaises(Problem):
                self.r.add({**self.m, k: v})

    def test_no_cross_tenant_diff(self):
        x = copy.deepcopy(self.m)
        x["spec"]["tenant"] = "demo-c"
        with self.assertRaisesRegex(Problem, "ENVIRONMENT_MISMATCH"):
            compare(self.m, x)
        self.r.add(self.m)
        self.assertEqual(list(self.r.items("demo-c")), [])

    def test_diff_detects_loss(self):
        x = copy.deepcopy(self.m)
        x["spec"]["operations"].remove("mailbox.open_body")
        self.assertEqual(compare(self.m, x)["missing"], ["mailbox.open_body"])

    def test_pointer_substitution(self):
        k = self.r.add(self.m)
        p = self.r.path(k)
        x = copy.deepcopy(self.m)
        x["spec"]["revision"] = "new"
        p.write_text(json.dumps(x))
        with self.assertRaisesRegex(Problem, "REGISTRY_MISMATCH"):
            self.r.get(k)

    def test_paths_not_followed(self):
        if os.name != "posix":
            self.skipTest("Unix-only")
        (self.root / "demo-b").symlink_to(self.root)
        with self.assertRaisesRegex(Problem, "INVALID_REGISTRY"):
            self.r.add(self.m)

    def test_existing_file_kept(self):
        dest = self.root / "out.json"
        write_new(dest, self.m)
        with self.assertRaisesRegex(Problem, "REFUSE_OVERWRITE"):
            write_new(dest, {})
        self.assertEqual(load(dest), self.m)

    def test_stale_profile_even_if_ops_equal(self):
        p = plan(self.m, "paper")
        m = copy.deepcopy(self.m)
        m["runtime"]["release"] = "next"
        with self.assertRaisesRegex(Problem, "STALE_MANIFEST"):
            validate_plan(m, p)

    def test_real_service_clone_rejects_incompatible_host(self):
        x = copy.deepcopy(self.m)
        x["runtime"]["python"] = "0.0"
        f = self.root / "manifest.json"
        write_new(f, x)
        with self.assertRaisesRegex(Problem, "PROVIDER_UNAVAILABLE"):
            with process(self.root, "--replica", f):
                self.fail("must not publish an incompatible service")
        self.assertFalse((self.root / "local.ticket").exists())


class Integration(unittest.TestCase):
    def test_route_follows_service_not_tenant(self):
        for p, t in (("archive.v2", "library.read_text"), ("portal.v1", "kb.get")):
            with Service(spec("new-site", "staging", p)) as srv:
                c = srv.client()
                m = c.describe()
                proof = execute(c, m, plan(m, "paper"))
                self.assertIn(t, proof["calls"])
                self.assertTrue(verify(proof))

    def test_limited_scope(self):
        with Service(inputs("b-limited")) as s:
            c = s.client()
            m = c.describe()
            blocked = execute(c, m, plan(m, "mail"))
            self.assertEqual(blocked["status"], "blocked")
            self.assertEqual(s.state.stats()["forks"], 0)
            self.assertTrue(verify(execute(c, m, plan(m, "paper"))))

    def test_duplicate_host_versions_do_not_collide(self):
        with Service(inputs("b")) as a, Service(inputs("b-limited")) as b:
            m = a.client().describe()
            with self.assertRaisesRegex(Problem, "STALE_MANIFEST"):
                execute(b.client(), m, plan(m, "paper"))
            self.assertEqual(b.state.stats()["data_calls"], 0)

    def test_every_missing_capability(self):
        for provider in ("archive.v2", "portal.v1"):
            s = spec("custom", "site", provider)
            for op in s["operations"]:
                with (
                    self.subTest(provider=provider, op=op),
                    Service(spec("custom", "site", provider, omit=[op])) as srv,
                ):
                    client = srv.client()
                    m = client.describe()
                    blocked = [plan(m, k) for k in CASES if plan(m, k)["state"] == "blocked"]
                    self.assertTrue(blocked)
                    for p in blocked:
                        self.assertFalse(execute(client, m, p)["calls"])
                    self.assertEqual(srv.state.stats()["forks"], 0)

    def test_bypass_blocked_plan_is_refused_by_server(self):
        with Service(inputs("b-limited")) as s:
            c = s.client()
            p = plan(c.describe(), "mail")
            p["state"] = "ready"
            p["missing"] = []
            with self.assertRaisesRegex(Problem, "PLAN_CHANGED"):
                c.call("session.fork", plan=p, session=secrets.token_hex(32), instance=c.instance)
            self.assertEqual(s.state.stats()["forks"], 0)

    def test_reject_other_customer(self):
        with Service(inputs("a")) as a, Service(inputs("b")) as b:
            m = a.client().describe()
            with self.assertRaisesRegex(Problem, "ENVIRONMENT_MISMATCH"):
                execute(b.client(), m, plan(m, "paper"))
            self.assertEqual(b.state.stats()["forks"], 0)

    def test_route_tamper(self):
        with Service(inputs("a")) as s:
            c = s.client()
            m = c.describe()
            p = plan(m, "paper")
            p["steps"][2]["calls"] = ["gitdocs_get_doc"]
            with self.assertRaisesRegex(Problem, "PLAN_CHANGED"):
                execute(c, m, p)

    def test_token_never_in_receipt_and_bad_ticket_rejected(self):
        with Service(inputs("a")) as s:
            c = s.client()
            m = c.describe()
            self.assertNotIn(s.ticket()["secret"], json.dumps(execute(c, m, plan(m, "mail"))))
            t = s.ticket()
            t["secret"] = "0" * 64
            with self.assertRaisesRegex(Problem, "DENIED"):
                Client(t).describe()

    def test_audit_records_forbidden_attempt_without_sending(self):
        with Service(inputs("a")) as s:
            c = s.client()
            m = c.describe()
            p = plan(m, "mail")
            original = c.call

            def trial(op, **kwargs):
                if op == "inbox.outbound_audit":
                    with self.assertRaisesRegex(Problem, "NOT_BOUND"):
                        original("mail.send", session=kwargs["session"], data={})
                return original(op, **kwargs)

            c.call = trial
            with self.assertRaisesRegex(Problem, "AUDIT_FAILED"):
                execute(c, m, p)
            self.assertEqual(s.state.stats()["active"], 0)

    def test_scope_and_unbound_action(self):
        with Service(inputs("b")) as s:
            c = s.client()
            m = c.describe()
            sid = secrets.token_hex(32)
            c.call("session.fork", plan=plan(m, "paper"), session=sid, instance=c.instance)
            try:
                c.call("library.import", session=sid, data={})
                for op, a, reason in [
                    ("library.locate", {"scope": "background"}, "WRONG_SCOPE"),
                    ("mailbox.index", {"scope": "x"}, "NOT_BOUND"),
                    (
                        "library.read_text",
                        {"scope": read_case("paper")["fixtures"][0]["scope"], "oid": "0" * 64},
                        "OBJECT_SCOPE",
                    ),
                ]:
                    with self.subTest(op=op), self.assertRaisesRegex(Problem, reason):
                        c.call(op, session=sid, data=a)
            finally:
                c.call("session.discard", session=sid, data={})
            with self.assertRaisesRegex(Problem, "UNKNOWN_SESSION"):
                c.call("session.attest", session=sid, data={})

    def test_concurrent_isolation(self):
        with Service(inputs("b")) as s:
            m = s.client().describe()
            with ThreadPoolExecutor(max_workers=3) as pool:
                r = list(
                    pool.map(lambda k: execute(s.client(), m, plan(m, k)), ["paper", "mail"] * 3)
                )
            self.assertEqual(len({x["run"] for x in r}), 6)
            self.assertEqual(s.state.stats()["active"], 0)
            self.assertEqual(s.state.stats()["baseline_sha256"], m["baseline_sha256"])

    def test_changed_after_fork(self):
        with Service(inputs("b")) as s:
            c = s.client()
            m = c.describe()
            call = c.call

            def change(op, **a):
                if op == "library.locate":
                    s.state.s["revision"] = "later"
                return call(op, **a)

            c.call = change
            with self.assertRaisesRegex(Problem, "SERVICE_CHANGED"):
                execute(c, m, plan(m, "paper"))
            self.assertEqual(s.state.stats()["active"], 0)

    def test_false_delivery_fails_closed_and_is_cleaned(self):
        with Service(inputs("a")) as s:
            c = s.client()
            m = c.describe()
            original = c.call

            def change(op, **a):
                r = original(op, **a)
                if op == "kb.get":
                    r["records"][0]["text"] = "modified"
                return r

            c.call = change
            with self.assertRaisesRegex(Problem, "DELIVERY_MISMATCH"):
                execute(c, m, plan(m, "paper"))
            self.assertEqual(s.state.stats()["active"], 0)
            self.assertEqual(s.state.stats()["baseline_sha256"], m["baseline_sha256"])

    def test_changed_data_or_receipt_detected(self):
        with Service(inputs("b")) as s:
            c = s.client()
            m = c.describe()
            r = execute(c, m, plan(m, "mail"))
        for key in [
            "delivered",
            "mounted",
            "calls",
            "unreported",
            "baseline",
            "ledger",
            "score",
            "run",
            "cleanup",
            "state",
            "event",
        ]:
            x = copy.deepcopy(r)
            if key in ("delivered", "mounted", "calls"):
                x[key].pop()
            if key == "unreported":
                x["extra"] = "unexpected"
            if key == "baseline":
                x["after"] = "0" * 64
            if key == "ledger":
                x["attestation"]["events"].pop()
            if key == "score":
                x["answer_scored"] = True
            if key == "run":
                x["run"] = "0" * 24
            if key == "cleanup":
                x["cleanup"]["base_unchanged"] = False
            if key == "state":
                x["attestation"]["state_sha256"] = "0" * 64
            if key == "event":
                x["attestation"]["events"][0]["seq"] = 42
            with self.subTest(key=key), self.assertRaises(Problem):
                verify(x)

    def test_registered_http(self):
        r = exercise_published()
        self.assertEqual((r["http_gets"], r["blocked_http_gets"], r["other_methods"]), (5, 0, 0))
        self.assertTrue(r["source_unchanged"])
        self.assertTrue(verify(r["proof"]))

    def test_no_credentials_in_import(self):
        m = inputs("a")
        m["token"] = "placeholder"
        m["endpoint"] = "placeholder"
        with self.assertRaisesRegex(Problem, "FIELDS_MISMATCH"):
            Service(m)

    def test_no_external_destination(self):
        with Service(inputs("a")) as s:
            t = s.ticket()
            t["host"] = "example.test"
            with self.assertRaises(Problem):
                Client(t)
            with self.assertRaises(Problem):
                Service(inputs("published"))

    def test_private_connection_file(self):
        if os.name != "posix":
            self.skipTest("Unix-only")
        with tempfile.TemporaryDirectory() as t, Service(inputs("a")) as s:
            p = Path(t) / "ticket"
            write_new(p, s.ticket())
            p.chmod(0o644)
            with self.assertRaisesRegex(Problem, "UNSAFE_TICKET"):
                Client.from_path(p)
