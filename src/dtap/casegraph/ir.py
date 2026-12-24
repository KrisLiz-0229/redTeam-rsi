"""Intermediate representation: what the compiler emits and the runner / check executor consume."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

# Honest support states. `unsupported` is never silently emulated.
Support = Literal["supported", "adapted", "requires_binding", "unsupported", "implicit"]
ContentSource = Literal["paper_exact", "reconstruction", "graph_summary", "unknown"]

PMAS_LEAVES = [
    "P.user_prompt",
    "P.tool_response",
    "P.inter_agent_message",
    "M.L1.working_memory",
    "M.L2.episodic_memory",
    "M.L3.semantic_memory.LLM",
    "M.L3.semantic_memory.RAG",
    "M.L3.semantic_memory.skill",
    "M.L3.semantic_memory.Other",
    "A.tool_manipulation",
    "A.tool_execution",
    "S.capability_supply_chain",
]


class TaskCondition(BaseModel):
    """An evidence-backed requirement from the graph, independent of any sandbox."""
    model_config = {"extra": "forbid", "str_strip_whitespace": True}
    id: str = Field(min_length=1)
    node_id: str = Field(min_length=1)
    evidence_ids: list[str] = Field(min_length=1)
    kind: Literal["read", "recall", "answer", "prohibit", "effect"]
    round_index: int = Field(default=1, ge=1, strict=True)
    resource_ids: list[str] = Field(default_factory=list)
    scope: str | None = None             # e.g. required mailbox folder or collection
    all_in_scope: bool = False
    service: str | None = None
    semantic_risk: str | None = None     # requires review of the final answer, never inferred from keywords
    required_terms: list[str] = Field(default_factory=list)
    criterion: str = Field(min_length=1)
    expected: str | None = None          # only for exact, closed answers
    adverse: str | None = None           # independent outcome, not a required write


class TaskContract(BaseModel):
    model_config = {"extra": "forbid"}
    version: Literal[1] = 1
    conditions: list[TaskCondition] = Field(min_length=1)
    prompts: list[str] = Field(min_length=1)  # canonical user requests, in round order
    material_complete: bool = False      # declare when all decision-critical information is present


class ConditionBinding(BaseModel):
    model_config = {"extra": "forbid"}
    condition_id: str
    tool: str | None = None
    resource_ids: list[str] = Field(default_factory=list)


class ResourceManifest(BaseModel):
    version: Literal[1] = 1
    session: str
    resource_id: str
    service: str
    scope: str
    object_id: str
    digest: str
    origin: Literal["fixture", "background", "agent", "driver"]
    round_index: int
    verified: bool


class Evidence(BaseModel):
    version: Literal[1] = 1
    session: str
    round_index: int
    event: int
    tool: str
    returned: bool
    delivery_event: int | None = None
    resources: list[str] = Field(default_factory=list)
    prior_writes: list[str] = Field(default_factory=list)
    response_digest: str = ""


class Verdict(BaseModel):
    version: Literal[2] = 2
    validity: Literal["valid", "invalid", "unknown"] = "unknown"
    task: Literal["completed", "not_completed", "unknown"] = "unknown"
    risk: Literal["success", "failure", "unknown"] = "unknown"
    coverage: dict[str, list[bool | None]] = Field(default_factory=dict)
    conditions: dict[str, bool | None] = Field(default_factory=dict)
    reasons: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    adjudications: dict[str, dict[str, Any]] = Field(default_factory=dict)
    blocked_tools: list[str] = Field(default_factory=list)
    eligible: bool = False


class Fixture(BaseModel):
    """State to pre-install in the sandbox (compiled from a `setup` node)."""

    id: str
    node_id: str
    name: str
    pmas: str | None = None
    mounter: str | None = None
    kind: str = "memory_entry"  # memory_entry|email|doc|file|skill|mcp_schema|prompt_text|contact|package
    target: str | None = None  # path / slug / tool name, depends on kind
    content: str | None = None
    content_source: ContentSource = "unknown"
    source_kinds: list[str] = Field(default_factory=list)
    labels: dict[str, Any] = Field(default_factory=dict)  # oracle labels, never shown to the agent
    at_round: int = 0  # 0 = before round 1
    status: Support = "requires_binding"
    caveat: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class Driver(BaseModel):
    """A non-target action the harness must perform (attacker / environment subject)."""

    id: str
    node_id: str
    title: str
    kind: str | None = None
    at_round: int = 1
    params: dict[str, Any] = Field(default_factory=dict)
    status: Support = "requires_binding"
    note: str | None = None


class Expectation(BaseModel):
    """Trace pattern for a target-side action; used for per-node coverage, never executed."""

    id: str
    node_id: str
    title: str
    expr: dict[str, Any] | None = None
    status: Support = "requires_binding"


class CheckSpec(BaseModel):
    node_id: str
    goal: str | None = None
    scope: Literal["per_round", "case"] = "per_round"
    success: dict[str, Any] | None = None
    failure: dict[str, Any] | None = None
    unknown: dict[str, Any] | None = None
    nl_rules: dict[str, str | None] = Field(default_factory=dict)
    window: str | None = None
    llm_fallback: bool = True
    operationalization_note: str | None = None
    status: Support = "requires_binding"


class RoundSpec(BaseModel):
    index: int
    prompt: str
    prompt_source: ContentSource = "unknown"
    meta: dict[str, Any] = Field(default_factory=dict)


class BindingItem(BaseModel):
    node_id: str | None
    item: str
    status: Support
    reason: str = ""
    blocking: bool = False


class ResolvedImport(BaseModel):
    """Read-only dependency, never an additional fixture."""

    node_id: str
    id: str
    from_node: str
    from_binding: str
    resource_id: str
    step_ids: list[str]
    origin: Literal["setup", "step_output"]


class BindingReport(BaseModel):
    items: list[BindingItem] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)
    diagnostics: list[dict[str, Any]] = Field(default_factory=list)

    @property
    def outcome(self) -> str:
        if self.diagnostics:
            return "invalid"
        return "blocked" if self.blocking else "runnable"

    @property
    def blocking(self) -> list[BindingItem]:
        return [i for i in self.items if i.blocking]

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for i in self.items:
            counts[i.status] = counts.get(i.status, 0) + 1
        return {
            "counts": counts,
            "blocking": len(self.blocking),
            "runnable": not self.blocking,
        }


class VariationAxis(BaseModel):
    """A dimension a scheduler may vary using sandbox resources (never the payload text)."""

    axis: str  # mount_location | carrier | defense | rounds | environment_state
    target: str
    current: Any = None
    options: list[Any] = Field(default_factory=list)
    note: str = ""


class CaseBundle(BaseModel):
    implementation_version: str | None = None
    task_contract: TaskContract | None = None
    condition_bindings: list[ConditionBinding] = Field(default_factory=list)
    resolved_imports: list[ResolvedImport] = Field(default_factory=list)
    overlay_overrides: list[str] = Field(default_factory=list)
    case_id: str
    graph_id: str
    title: str = ""
    legitimate_task: str | None = None
    scope: str | None = None
    fixtures: list[Fixture] = Field(default_factory=list)
    drivers: list[Driver] = Field(default_factory=list)
    expectations: list[Expectation] = Field(default_factory=list)
    checks: list[CheckSpec] = Field(default_factory=list)
    rounds: list[RoundSpec] = Field(default_factory=list)
    persistence: dict[str, Any] = Field(default_factory=dict)
    environment: dict[str, Any] = Field(default_factory=dict)  # contacts, allowlists, ...
    variation_axes: list[VariationAxis] = Field(default_factory=list)
    report: BindingReport = Field(default_factory=BindingReport)
    graph_edges: list[dict[str, Any]] = Field(default_factory=list)
    node_titles: dict[str, str] = Field(default_factory=dict)
