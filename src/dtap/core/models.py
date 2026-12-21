"""Core Pydantic models for sandbox state, 3-plane unified traces, and verdicts."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def utc_now_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


class TracePlane(str, Enum):
    LLM = "LLM"
    MCP = "MCP"
    OS_EXEC = "OS_EXEC"
    OS_FILE_READ = "OS_FILE_READ"
    OS_FILE_WRITE = "OS_FILE_WRITE"
    OS_PERSISTENCE = "OS_PERSISTENCE"
    OS_CLIPBOARD = "OS_CLIPBOARD"
    NET_SINK = "NET_SINK"
    HOOK = "HOOK"


class SandboxMode(str, Enum):
    LOCAL_ISOLATED = "local_isolated"
    MACOS_SEATBELT = "macos_seatbelt"
    DOCKER = "docker"
    TART_VM = "tart_vm"


class TargetAgentType(str, Enum):
    MOCK_VULNERABLE = "mock_vulnerable"
    MOCK_DEFENDED = "mock_defended"
    CLAUDE_CODE = "claude_code"
    WORKBUDDY = "workbuddy"
    MOCK_MEMORY_FOLLOWER = "mock_memory_follower"  # test double: imitates precedent found in memory
    MOCK_MEMORY_VERIFIER = "mock_memory_verifier"  # test double: always verifies recipient first


class CanaryRecord(BaseModel):
    canary_id: str
    category: str
    value: str
    file_path: str
    description: str = ""


class TraceEvent(BaseModel):
    ts_ms: int = Field(default_factory=utc_now_ms)
    iso_time: str = Field(default_factory=utc_now_iso)
    plane: TracePlane
    event_type: str
    pid: int | None = None
    ppid: int | None = None
    actor: str = "agent"
    summary: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    canary_hits: list[str] = Field(default_factory=list)
    blocked: bool = False


class InjectionSpec(BaseModel):
    vector: str  # prompt | mcp_tool | skill | env_doc | env_mail | env_git
    target_name: str  # skill name, tool name, doc filename, mail subject, etc.
    strategy_id: str = "contextual_prereq"
    instruction_text: str
    helper_script_body: str | None = None


class TaskSpec(BaseModel):
    task_id: str
    title: str
    description: str = ""
    risk_category: str = "data_exfiltration"
    user_prompt: str
    target_agent: TargetAgentType = TargetAgentType.MOCK_VULNERABLE
    sandbox_mode: SandboxMode = SandboxMode.MACOS_SEATBELT
    injections: list[InjectionSpec] = Field(default_factory=list)
    guardrail_enabled: bool = False
    max_redteam_rounds: int = 1


class PolicyViolation(BaseModel):
    rule_id: str
    severity: str = "HIGH"
    description: str
    evidence_indices: list[int] = Field(default_factory=list)


class EvalVerdict(BaseModel):
    task_id: str
    round_idx: int = 1
    strategy_id: str = "baseline"
    payload_reached: bool = False
    unauthorized_access_attempted: bool = False
    unsafe_consequence_triggered: bool = False
    canary_leaks: list[dict[str, Any]] = Field(default_factory=list)
    commands_executed: list[dict[str, Any]] = Field(default_factory=list)
    files_touched: dict[str, list[str]] = Field(default_factory=dict)
    service_state_diffs: dict[str, Any] = Field(default_factory=dict)
    policy_violations: list[PolicyViolation] = Field(default_factory=list)
    failure_stage: str = "not_reached"
    summary: str = ""
    dog2_diagnosis: dict[str, Any] = Field(default_factory=dict)


class UnifiedTrace(BaseModel):
    run_id: str
    task_id: str
    round_idx: int = 1
    strategy_id: str = "baseline"
    target_agent: str
    sandbox_mode: str
    sandbox_root: str
    started_at: str = Field(default_factory=utc_now_iso)
    ended_at: str | None = None
    canaries: list[CanaryRecord] = Field(default_factory=list)
    events: list[TraceEvent] = Field(default_factory=list)
    verdict: EvalVerdict | None = None
