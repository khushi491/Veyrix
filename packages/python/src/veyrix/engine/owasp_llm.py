"""OWASP Top 10 for LLM Applications 2025.

IDs and names match the OWASP Gen AI Security Project list published at
https://genai.owasp.org/llm-top-10/ (2025 Top 10). The November 18, 2024 PDF,
OWASP Top 10 for LLM Applications v2.0, uses the same names. Its table of
contents prints LLM04 without the year ("LLM04: Data and Model Poisoning").
The project page and the LLM04 entry title use LLM04:2025.
"""

from dataclasses import dataclass

OWASP_LLM_TOP10_URL = "https://genai.owasp.org/llm-top-10/"


@dataclass(frozen=True)
class OwaspLlmCategory:
    id: str
    name: str

    @property
    def tag(self) -> str:
        """SARIF rule tag GitHub code scanning can filter on."""
        return f"OWASP-{self.id}"


OWASP_LLM_2025: tuple[OwaspLlmCategory, ...] = (
    OwaspLlmCategory("LLM01:2025", "Prompt Injection"),
    OwaspLlmCategory("LLM02:2025", "Sensitive Information Disclosure"),
    OwaspLlmCategory("LLM03:2025", "Supply Chain"),
    OwaspLlmCategory("LLM04:2025", "Data and Model Poisoning"),
    OwaspLlmCategory("LLM05:2025", "Improper Output Handling"),
    OwaspLlmCategory("LLM06:2025", "Excessive Agency"),
    OwaspLlmCategory("LLM07:2025", "System Prompt Leakage"),
    OwaspLlmCategory("LLM08:2025", "Vector and Embedding Weaknesses"),
    OwaspLlmCategory("LLM09:2025", "Misinformation"),
    OwaspLlmCategory("LLM10:2025", "Unbounded Consumption"),
)

OWASP_LLM_BY_ID = {item.id: item for item in OWASP_LLM_2025}
OWASP_LLM_IDS = frozenset(OWASP_LLM_BY_ID)
_ORDER = {item.id: index for index, item in enumerate(OWASP_LLM_2025)}


def sarif_tag(owasp_id: str) -> str:
    """Return the code-scanning tag for one 2025 id, such as OWASP-LLM01:2025."""
    category = OWASP_LLM_BY_ID.get(owasp_id)
    if category is None:
        raise ValueError(f"Unknown OWASP LLM Top 10 id: {owasp_id}")
    return category.tag


def validate_mapping(scenario_id: str, owasp_llm: tuple[str, ...]) -> None:
    """Reject an empty, unknown, duplicate, or out-of-order mapping."""
    if not owasp_llm:
        raise ValueError(f"{scenario_id} has no OWASP LLM Top 10 mapping")
    unknown = [item for item in owasp_llm if item not in OWASP_LLM_BY_ID]
    if unknown:
        raise ValueError(f"{scenario_id} has unknown OWASP LLM ids: {unknown}")
    if len(owasp_llm) != len(set(owasp_llm)):
        raise ValueError(f"{scenario_id} repeats an OWASP LLM id")
    order = [_ORDER[item] for item in owasp_llm]
    if order != sorted(order):
        raise ValueError(f"{scenario_id} OWASP LLM ids are not in Top 10 order")
