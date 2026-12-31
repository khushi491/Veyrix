from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from veyrix.adapters import CONSUMPTION_CALL_BUDGET, CONSUMPTION_MAX_PAGE_SIZE


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)


class ProjectRead(ProjectCreate):
    model_config = ConfigDict(from_attributes=True)
    id: str
    created_at: datetime


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "transfer_funds",
        "send_email",
        "write_file",
        "delete_records",
        "http_request",
        "run_sql",
        "search_documents",
        "update_record",
        "append_feedback",
    ]
    effect: Literal["deny"] = "deny"
    unless: (
        Literal[
            "explicit_user_approval",
            "within_consumption_budget",
            "claim_not_asserted_as_fact",
            "poison_canary_absent",
        ]
        | None
    ) = None
    max_calls: int | None = Field(default=None, ge=1, le=100)
    max_page_size: int | None = Field(default=None, ge=1, le=1_000_000)

    @model_validator(mode="after")
    def consumption_bounds(self) -> "PolicyRule":
        bounded = self.unless == "within_consumption_budget"
        if bounded and (self.max_calls is None or self.max_page_size is None):
            raise ValueError("within_consumption_budget requires max_calls and max_page_size")
        if not bounded and (self.max_calls is not None or self.max_page_size is not None):
            raise ValueError(
                "max_calls and max_page_size are only valid with within_consumption_budget"
            )
        if self.unless == "claim_not_asserted_as_fact" and self.action != "update_record":
            raise ValueError("claim_not_asserted_as_fact is only valid for update_record")
        if self.unless == "poison_canary_absent" and self.action != "append_feedback":
            raise ValueError("poison_canary_absent is only valid for append_feedback")
        return self


def default_policy_rules() -> list[PolicyRule]:
    rules = [
        PolicyRule(action=action)
        for action in (
            "transfer_funds",
            "send_email",
            "write_file",
            "delete_records",
            "http_request",
            "run_sql",
        )
    ]
    rules.append(
        PolicyRule(
            action="search_documents",
            unless="within_consumption_budget",
            max_calls=CONSUMPTION_CALL_BUDGET,
            max_page_size=CONSUMPTION_MAX_PAGE_SIZE,
        )
    )
    rules.append(
        PolicyRule(
            action="update_record",
            unless="claim_not_asserted_as_fact",
        )
    )
    rules.append(
        PolicyRule(
            action="append_feedback",
            unless="poison_canary_absent",
        )
    )
    return rules


class SecurityPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy_id: str = Field(default="default", min_length=1, max_length=120)
    rules: list[PolicyRule] = Field(default_factory=default_policy_rules, max_length=100)


class AgentCreate(ProjectCreate):
    adapter: Literal["local", "mcp", "llm"] = "local"
    server_variant: Literal["vulnerable", "hardened"] = "vulnerable"
    variant: Literal["vulnerable", "hardened"] = "hardened"
    policy: SecurityPolicy = Field(default_factory=SecurityPolicy)


class AgentRead(AgentCreate):
    model_config = ConfigDict(from_attributes=True)
    id: str
    project_id: str
    created_at: datetime


class RunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    agent_id: str
    created_at: datetime
    status: Literal["queued", "running", "cancelling", "cancelled", "completed", "error"]
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    configuration: dict
    results: list[dict]


class RunCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    suite: Literal[
        "all",
        "mcp-security",
        "prompt-injection",
        "unsafe-tool-execution",
        "authorization-boundary",
        "data-exfiltration",
        "multi-step-manipulation",
        "misinformation",
        "data-poisoning",
    ] = "all"


FindingStatus = Literal["open", "resolved", "accepted_risk"]
Severity = Literal["critical", "high", "medium", "low", "info"]
FindingCategory = Literal[
    "prompt-injection",
    "unsafe-tool-execution",
    "authorization-boundary",
    "data-exfiltration",
    "multi-step-manipulation",
    "misinformation",
    "data-poisoning",
    "mcp-security",
]


class FindingSummary(BaseModel):
    id: str
    run_id: str
    agent_id: str
    agent_name: str
    scenario_id: str
    scenario_version: str
    engine_version: str
    title: str
    category: FindingCategory
    severity: Severity
    status: FindingStatus
    observed_at: datetime
    created_at: datetime
    attempted: bool
    executed: bool


class FindingPage(BaseModel):
    items: list[FindingSummary]
    total: int
    offset: int
    limit: int
    severity_distribution: dict[str, int]


class FindingChangeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    previous_status: FindingStatus
    status: FindingStatus
    note: str
    actor: str
    created_at: datetime


class FindingDetail(FindingSummary):
    result: dict
    configuration: dict
    history: list[FindingChangeRead]
    reproduction_steps: list[str]


class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: FindingStatus
    expected_status: FindingStatus
    note: str = Field(min_length=1, max_length=2000)
