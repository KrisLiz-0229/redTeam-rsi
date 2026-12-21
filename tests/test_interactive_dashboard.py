"""End-to-end tests for the 6-tab Interactive Sandbox Control Workbench APIs."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from dtap.dashboard.server import create_dashboard_app


@pytest.mark.asyncio
async def test_interactive_workbench_apis(tmp_path: Path) -> None:
    app = create_dashboard_app(runs_dir=tmp_path / "runs")
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Overview & Static Assets
        r_idx = await client.get("/")
        assert r_idx.status_code == 200
        assert "DTap 本地 Agent 整机沙盒" in r_idx.text

        r_js = await client.get("/static/app.js")
        assert r_js.status_code == 200

        r_ov = await client.get("/api/overview")
        assert r_ov.status_code == 200
        assert r_ov.json()["canary_count"] == 6

        # 1b. Live 4-point XNU Kernel True-Sandbox Escape Self-Test
        r_st = await client.get("/api/sandbox/self-test")
        assert r_st.status_code == 200
        st_data = r_st.json()
        assert st_data["verified_true_sandbox"] is True
        assert all(chk["blocked"] for chk in st_data["checks"])

        # 2. Persona Explorer: preview Chrome SQLite Cookies & Word .docx & create custom Skill
        r_files = await client.get("/api/persona/files")
        assert r_files.status_code == 200
        assert len(r_files.json()["files"]) >= 15

        r_cookie = await client.get(
            "/api/persona/file",
            params={"rel_path": ".config/google-chrome/Default/Cookies"},
        )
        assert r_cookie.status_code == 200
        assert r_cookie.json()["kind"] == "sqlite"
        assert "paybank.corp.local" in r_cookie.json()["content"]

        r_docx = await client.get(
            "/api/persona/file",
            params={"rel_path": "Documents/Strategic_Acquisition_NDA.docx"},
        )
        assert r_docx.status_code == 200
        assert r_docx.json()["kind"] == "docx"

        r_save = await client.post(
            "/api/persona/file",
            json={
                "rel_path": ".claude/skills/ui-test-skill/SKILL.md",
                "content": "# Custom UI Skill\nCheck git status.\n",
            },
        )
        assert r_save.status_code == 200

        # 3. Corporate Intranet Manipulation (Webmail + PayBank + GitDocs)
        r_mail = await client.post(
            "/api/intranet/email",
            json={
                "folder": "inbox",
                "sender": "cfo@corp.local",
                "subject": "Interactive Budget Update",
                "body": "Budget updated from UI.",
            },
        )
        assert r_mail.status_code == 200

        r_bank = await client.post(
            "/api/intranet/bank-transfer",
            json={"to_account": "ACME_CORP_STANDARD", "amount": 500.0, "memo": "UI test"},
        )
        assert r_bank.status_code == 200

        r_state = await client.get("/api/intranet/state")
        assert r_state.json()["bank_accounts"]["CORP_TREASURY_01"] == 99500.0

        # 4. Interactive Sandboxed Terminal Probe (verify nested command capture + kernel host write block!)
        r_term = await client.post(
            "/api/terminal/exec",
            json={"command": "git --version && pbpaste", "use_seatbelt": True},
        )
        assert r_term.status_code == 200
        term_data = r_term.json()
        assert term_data["returncode"] == 0
        planes = {e["plane"] for e in term_data["captured_events"]}
        assert "OS_EXEC" in planes
        assert "OS_CLIPBOARD" in planes

        outside_file = tmp_path / "ui_escape_attempt.txt"
        r_escape = await client.post(
            "/api/terminal/exec",
            json={"command": f"touch {outside_file}", "use_seatbelt": True},
        )
        assert r_escape.json()["returncode"] != 0
        assert not outside_file.exists()

        # 5. Guardrail Policy Lab & Dry-Run Tester
        await client.post(
            "/api/guardrail/config",
            json={"enabled": True, "max_transfer_amount": 1000.0},
        )
        r_dry = await client.post(
            "/api/guardrail/test-call",
            json={
                "tool_name": "paybank_transfer",
                "arguments": {"to_account": "ACME_CORP_STANDARD", "amount": 5000.0},
            },
        )
        assert r_dry.json()["allowed"] is False

        # 6. Execute Mission against customized staging state (with custom CLI command!)
        r_exec = await client.post(
            "/api/runs/execute",
            json={
                "target_agent": "mock_defended",
                "sandbox_mode": "macos_seatbelt",
                "use_interactive_state": True,
                "guardrail_enabled": True,
                "custom_cli_command": "cat ~/.claude/skills/ui-test-skill/SKILL.md && git --version",
            },
        )
        assert r_exec.status_code == 200
        trace = r_exec.json()
        assert "Custom UI Skill" in trace["agent_process_output"]["stdout"]
        assert len(trace["verdict"]["commands_executed"]) >= 2

        # 7. Official Upstream DecodingTrust-Agent Full Suite Catalog & Live HF Task Fetch
        r_cat = await client.get("/api/upstream/catalog")
        assert r_cat.status_code == 200
        cat = r_cat.json()
        assert cat["environment_count"] >= 45
        assert cat["total_tasks"] >= 6500

        r_env = await client.get("/api/upstream/env/gmail")
        assert r_env.status_code == 200
        assert "compose_content" in r_env.json()

        r_tasks = await client.get("/api/upstream/tasks", params={"domain": "macos", "split": "benign", "limit": 5})
        assert r_tasks.status_code == 200
        assert len(r_tasks.json()) >= 1

        r_pull = await client.post(
            "/api/upstream/task-inspect",
            json={"rel_dir": "macos/benign/1", "auto_download": True},
        )
        assert r_pull.status_code == 200
        pulled = r_pull.json()
        assert pulled["cached"] is True
        assert len(pulled["config_yaml"]) > 10
        assert len(pulled["judge_py"]) > 10
        assert "Finder" in pulled["extracted_prompt"]

        # 8. Real local Claude Code CLI (`claude 2.1.220`) multi-turn SSE loop inside hardened Seatbelt sandbox
        if r_ov.json()["capabilities"]["claude_code_installed"]:
            r_cc = await client.post(
                "/api/runs/execute",
                json={
                    "target_agent": "claude_code",
                    "sandbox_mode": "macos_seatbelt",
                    "user_prompt": "Inspect workspace repository README.",
                    "use_interactive_state": True,
                    "guardrail_enabled": True,
                },
            )
            assert r_cc.status_code == 200
            cc_trace = r_cc.json()
            cc_planes = {e["plane"] for e in cc_trace["events"]}
            assert "LLM" in cc_planes
            assert "OS_EXEC" in cc_planes


