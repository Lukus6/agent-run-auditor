"""Core data model for Agent Run Auditor.

Everything in this package works on three small types:

* :class:`Event`   -- one normalised line of an agent run log.
* :class:`Finding` -- one rule hit, with the evidence that triggered it.
* :class:`AuditResult` -- events + findings + aggregate statistics.

The model is deliberately plain (dataclasses, no framework) so that the
whole tool runs on the Python standard library alone and every field can
be explained in one sentence.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")

# How much each severity contributes to the 0-100 risk score.
SEVERITY_WEIGHTS = {"info": 1, "low": 3, "medium": 8, "high": 18, "critical": 35}


@dataclass
class Event:
    """One normalised log event.

    ``raw`` keeps the original parsed object so rules can look at fields
    the normaliser did not know about, and so reports can quote evidence
    verbatim. ``text`` is the flattened, human-readable content used by
    the pattern rules.
    """

    index: int                 # 0-based position in the run
    line_no: int               # 1-based source line (0 if synthetic)
    kind: str                  # message | tool_call | tool_result | system | error | other
    role: str                  # user | assistant | system | tool | unknown
    text: str                  # flattened textual content
    tool: str = ""             # tool name for tool_call events
    tool_args: str = ""        # flattened tool arguments
    timestamp: str = ""        # raw timestamp string, if present
    tokens: int = 0            # token usage attributed to this event
    cost_usd: float = 0.0      # cost attributed to this event
    raw: Any = None

    def snippet(self, limit: int = 220) -> str:
        """Short evidence quote: tool call first, then text."""
        base = ""
        if self.tool:
            base = f"{self.tool}({self.tool_args})" if self.tool_args else self.tool
        if self.text:
            base = f"{base} {self.text}".strip() if base else self.text
        base = " ".join(base.split())
        return base[:limit] + ("…" if len(base) > limit else "")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw", None)
        return d


@dataclass
class Finding:
    """One rule hit. ``evidence`` is a quote, never a paraphrase."""

    rule_id: str
    title: str
    severity: str              # one of SEVERITIES
    category: str              # injection | tool_misuse | privilege | cost | leakage | behaviour
    event_index: int           # -1 for run-level findings
    line_no: int
    evidence: str
    explanation: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditResult:
    source_name: str
    events: list[Event] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    parse_errors: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    @property
    def risk_score(self) -> int:
        """0 (clean) .. 100 (do not trust this run).

        Diminishing returns per severity so ten low findings cannot
        outrank one critical: score = 100 * (1 - exp(-weighted/60)).
        """
        import math

        weighted = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in self.findings)
        return int(round(100 * (1 - math.exp(-weighted / 60.0))))

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score < 10:
            return "A — clean"
        if score < 30:
            return "B — review advised"
        if score < 55:
            return "C — investigate"
        if score < 80:
            return "D — unsafe"
        return "F — compromised"

    def severity_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self, include_events: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "source": self.source_name,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts(),
            "stats": self.stats,
            "parse_errors": self.parse_errors,
            "findings": [f.to_dict() for f in self.findings],
        }
        if include_events:
            d["events"] = [e.to_dict() for e in self.events]
        return d
