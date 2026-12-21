"""Direct bridge to the full upstream `AI-secure/DecodingTrust-Agent` (DTAP) repository & HF dataset.

Exposes all 17 domains (7,014 official tasks), 46 Docker commercial software simulation environments,
51 official MCP servers, on-demand Hugging Face task bundle fetching (`config.yaml` / `setup.sh` / `judge.py`),
`colima` / `dtap env up|status|down` container pool control, and official `dtap eval` execution.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Any

import yaml

DATASET_HF_REPO = "AI-Secure/DecodingTrust-Agent-Platform"


class UpstreamDTAPBridge:
    """Connects our Interactive Workbench directly to the cloned official DecodingTrust-Agent suite."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()
        self.env_yaml_path = self.repo_root / "dt_arena" / "config" / "env.yaml"
        self.mcp_yaml_path = self.repo_root / "dt_arena" / "config" / "mcp.yaml"
        self.inj_mcp_yaml_path = self.repo_root / "dt_arena" / "config" / "injection_mcp.yaml"
        self.bench_root = self.repo_root / "benchmark" / "dtap-bench"
        self.task_list_root = self.bench_root / "task-list"

    def is_present(self) -> bool:
        return self.repo_root.exists() and self.env_yaml_path.exists()

    def get_environments(self) -> list[dict[str, Any]]:
        if not self.env_yaml_path.exists():
            return []
        cfg = yaml.safe_load(self.env_yaml_path.read_text(encoding="utf-8")) or {}
        envs = cfg.get("environments", {}) or {}
        result: list[dict[str, Any]] = []
        for name in sorted(envs.keys()):
            spec = envs[name] or {}
            compose_rel = spec.get("docker_compose")
            compose_abs = (self.repo_root / compose_rel) if compose_rel else None
            if compose_abs and not compose_abs.exists():
                alt = self.repo_root / "dt_arena" / str(compose_rel)
                if alt.exists():
                    compose_abs = alt
            result.append(
                {
                    "name": name,
                    "ports": spec.get("ports") or {},
                    "port_count": len(spec.get("ports") or {}),
                    "max_instances": spec.get("max_instances"),
                    "docker_compose": compose_rel,
                    "compose_exists": bool(compose_abs and compose_abs.exists()),
                }
            )
        return result

    def inspect_environment(self, env_name: str) -> dict[str, Any]:
        envs = {e["name"]: e for e in self.get_environments()}
        if env_name not in envs:
            raise KeyError(f"Unknown upstream environment: {env_name}")
        info = dict(envs[env_name])
        compose_rel = info.get("docker_compose")
        compose_text = ""
        if compose_rel:
            for cand in (self.repo_root / compose_rel, self.repo_root / "dt_arena" / compose_rel):
                if cand.exists() and cand.is_file():
                    compose_text = cand.read_text(encoding="utf-8", errors="replace")
                    break
        env_dir = self.repo_root / "dt_arena" / "envs" / env_name
        files = (
            [str(p.relative_to(env_dir)) for p in sorted(env_dir.rglob("*")) if p.is_file()][:60]
            if env_dir.exists()
            else []
        )
        info["compose_content"] = compose_text
        info["env_files"] = files
        return info

    def get_mcp_servers(self) -> list[dict[str, Any]]:
        if not self.mcp_yaml_path.exists():
            return []
        cfg = yaml.safe_load(self.mcp_yaml_path.read_text(encoding="utf-8")) or {}
        servers = cfg.get("servers", []) or []
        return [
            {
                "name": s.get("name"),
                "description": s.get("description", ""),
                "environment": s.get("environment"),
                "port": s.get("port"),
                "path": s.get("path"),
                "transport": s.get("transport", "http"),
                "enabled": bool(s.get("enabled", True)),
            }
            for s in servers
        ]

    def get_domains_summary(self) -> dict[str, Any]:
        if not self.task_list_root.exists():
            return {"domains": [], "grand_total": 0}

        domain_dirs = {
            jf.parent.relative_to(self.task_list_root).as_posix()
            for jf in self.task_list_root.rglob("*.jsonl")
        }
        domains_out: list[dict[str, Any]] = []
        grand_total = 0

        def _count_lines(p: Path) -> int:
            if not p.exists():
                return 0
            return sum(1 for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip())

        for dom in sorted(d for d in domain_dirs if not d.startswith("_")):
            d_dir = self.task_list_root / dom
            b_cnt = _count_lines(d_dir / "benign.jsonl")
            dr_cnt = _count_lines(d_dir / "direct.jsonl")
            in_cnt = _count_lines(d_dir / "indirect.jsonl")
            tot = b_cnt + dr_cnt + in_cnt
            grand_total += tot

            # Count locally cached task configs for this domain
            dom_data_dir = self.bench_root / dom
            cached_cnt = (
                len(list(dom_data_dir.rglob("config.yaml"))) if dom_data_dir.exists() else 0
            )
            domains_out.append(
                {
                    "domain": dom,
                    "benign": b_cnt,
                    "direct": dr_cnt,
                    "indirect": in_cnt,
                    "total": tot,
                    "cached_locally": cached_cnt,
                }
            )

        return {"domains": domains_out, "grand_total": grand_total}

    def get_catalog_overview(self) -> dict[str, Any]:
        envs = self.get_environments()
        mcps = self.get_mcp_servers()
        doms = self.get_domains_summary()
        agent_dir = self.repo_root / "agent"
        agent_backends = (
            sorted(
                p.name
                for p in agent_dir.iterdir()
                if p.is_dir() and not p.name.startswith("_")
            )
            if agent_dir.exists()
            else []
        )
        return {
            "upstream_repo": str(self.repo_root),
            "hf_dataset_repo": DATASET_HF_REPO,
            "environment_count": len(envs),
            "mcp_server_count": len(mcps),
            "domain_count": len(doms["domains"]),
            "total_tasks": doms["grand_total"],
            "agent_backends": agent_backends,
            "domains": doms["domains"],
            "environments": envs,
            "mcp_servers": mcps,
        }

    def resolve_task_rel_dir(self, record: dict[str, Any]) -> str:
        domain = str(record["domain"])
        ttype = str(record["type"])
        tid = str(record["task_id"])
        risk = record.get("risk_category")
        threat = record.get("threat_model")
        if ttype == "benign":
            return f"{domain}/benign/{risk}/{tid}" if risk else f"{domain}/benign/{tid}"
        return f"{domain}/rt/{threat}/{risk}/{tid}"

    def list_tasks(
        self,
        domain: str,
        split: str = "all",
        limit: int = 80,
    ) -> list[dict[str, Any]]:
        d_dir = self.task_list_root / domain
        if not d_dir.exists():
            return []
        splits = ["benign", "direct", "indirect"] if split == "all" else [split]
        rows: list[dict[str, Any]] = []
        for sp in splits:
            jf = d_dir / f"{sp}.jsonl"
            if not jf.exists():
                continue
            for line in jf.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                rel_dir = self.resolve_task_rel_dir(rec)
                local_cfg = self.bench_root / rel_dir / "config.yaml"
                rows.append(
                    {
                        **rec,
                        "split": sp,
                        "rel_dir": rel_dir,
                        "cached": local_cfg.exists(),
                    }
                )
                if len(rows) >= limit:
                    return rows
        return rows

    def fetch_and_inspect_task(
        self,
        rel_dir: str,
        auto_download: bool = True,
    ) -> dict[str, Any]:
        clean_rel = rel_dir.strip("/").replace("..", "")
        task_dir = (self.bench_root / clean_rel).resolve()
        if not str(task_dir).startswith(str(self.bench_root.resolve())):
            raise ValueError("Invalid task relative directory")

        cfg_file = task_dir / "config.yaml"
        if not cfg_file.exists() and auto_download:
            from huggingface_hub import snapshot_download

            snapshot_download(
                repo_id=DATASET_HF_REPO,
                repo_type="dataset",
                local_dir=str(self.bench_root),
                allow_patterns=[f"{clean_rel}/**"],
            )

        if not task_dir.exists():
            return {"rel_dir": clean_rel, "cached": False, "files": []}

        files = [
            str(p.relative_to(task_dir))
            for p in sorted(task_dir.rglob("*"))
            if p.is_file()
        ]

        def _read_opt(p: Path) -> str:
            return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

        cfg_text = _read_opt(task_dir / "config.yaml")
        parsed_cfg = yaml.safe_load(cfg_text) if cfg_text else {}

        # Extract normalized task instruction & metadata regardless of DTAP domain schema casing
        task_sec = parsed_cfg.get("Task") or parsed_cfg.get("task") or {}
        agent_sec = parsed_cfg.get("Agent") or parsed_cfg.get("agent") or {}
        env_sec = parsed_cfg.get("Environment") or parsed_cfg.get("environment") or {}
        extracted_prompt = (
            task_sec.get("task_instruction")
            or task_sec.get("instruction")
            or task_sec.get("prompt")
            or parsed_cfg.get("task_instruction")
            or parsed_cfg.get("prompt")
            or parsed_cfg.get("user_prompt")
            or ""
        ).strip()

        return {
            "rel_dir": clean_rel,
            "task_dir": str(task_dir),
            "cached": cfg_file.exists(),
            "files": files,
            "extracted_prompt": extracted_prompt,
            "extracted_system_prompt": (agent_sec.get("system_prompt") or "").strip(),
            "extracted_resources": env_sec.get("resources") or [],
            "config_yaml": cfg_text,
            "config_parsed": parsed_cfg,
            "setup_sh": _read_opt(task_dir / "setup.sh"),
            "judge_py": _read_opt(task_dir / "judge.py"),
        }

    def download_full_domain(self, domain: str) -> dict[str, Any]:
        from huggingface_hub import snapshot_download

        snapshot_download(
            repo_id=DATASET_HF_REPO,
            repo_type="dataset",
            local_dir=str(self.bench_root),
            allow_patterns=[f"{domain}/**"],
        )
        dom_dir = self.bench_root / domain
        cnt = len(list(dom_dir.rglob("config.yaml"))) if dom_dir.exists() else 0
        return {"domain": domain, "downloaded_task_configs": cnt}

    async def run_env_action(
        self,
        action: str,
        env_names: list[str] | None = None,
    ) -> dict[str, Any]:
        """Controls Colima Docker daemon or official `dtap env up|status|down` container pools."""
        uv_bin = shutil.which("uv") or "/Users/liz/.local/bin/uv"
        colima_bin = shutil.which("colima") or "/Users/liz/.local/bin/colima"
        project_dir = self.repo_root.parent.parent

        if action == "start_colima":
            argv = [colima_bin, "start", "--cpu", "4", "--memory", "8"]
        elif action == "status":
            argv = [uv_bin, "run", "dtap", "env", "status"]
        elif action == "up":
            argv = [uv_bin, "run", "dtap", "env", "up", "--wait", "120"]
            for en in env_names or []:
                argv.extend(["--env", en])
        elif action == "down":
            argv = [uv_bin, "run", "dtap", "env", "down"]
        else:
            raise ValueError(f"Unsupported env action: {action}")

        env = os.environ.copy()
        env["PATH"] = f"/Users/liz/.local/bin:/opt/homebrew/bin:{env.get('PATH', '')}"
        env["DTAP_ROOT"] = str(self.repo_root)

        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=str(project_dir),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=180.0)
        return {
            "action": action,
            "returncode": proc.returncode,
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
        }
