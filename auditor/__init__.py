"""Agent Run Auditor — deterministic auditing for AI agent run logs."""

__version__ = "1.1.0"

from .models import AuditResult, Event, Finding
from .parser import parse_log
from .rules import AuditConfig, audit_events, audit_text, rule_catalog

__all__ = [
    "__version__", "AuditConfig", "AuditResult", "Event", "Finding",
    "audit_events", "audit_text", "parse_log", "rule_catalog",
]
