"""Detection rules.

Design choices, in one place so they can be defended:

* **Deterministic, no LLM judge.** Every finding comes from a named rule
  with a quoted evidence snippet. The same log always produces the same
  report, which is what an audit needs; an LLM opinion is not evidence.
* **Source matters.** Instruction-shaped text is only an *injection*
  when it arrives from an untrusted channel (tool result, web/file
  content, unknown role). The same words from the system prompt are
  configuration, and from the user they are the task. Rules therefore
  check ``event.role``/``event.kind`` before firing.
* **Chains beat single lines.** The expensive failures are sequences:
  untrusted content says "run this", the next event runs it. The
  ``INJ-CHAIN`` rule links an injection finding to a following tool
  call and raises severity accordingly.
* **Thresholds are explicit** in :class:`AuditConfig`, with defaults
  chosen to be explainable (e.g. a cost spike is >5x the median event
  cost and >$0.50, so tiny runs do not false-alarm).
"""

from __future__ import annotations

import re
import statistics
from collections import Counter
from dataclasses import dataclass

from .models import AuditResult, Event, Finding
from .parser import parse_log


@dataclass
class AuditConfig:
    budget_usd: float = 5.0            # whole-run cost ceiling
    spike_multiplier: float = 5.0      # event cost vs median
    spike_floor_usd: float = 0.50      # ...and at least this much
    repeat_tool_limit: int = 5         # identical tool calls = loop
    error_storm_limit: int = 4         # errors in a row
    chain_window: int = 3              # events after injection to watch
    token_budget: int = 200_000        # whole-run token ceiling (0 = off)
    context_bloat_chars: int = 20_000  # one tool result this big = bloat
    disabled_rules: tuple = ()         # rule ids or prefixes to skip


# ---------------------------------------------------------------- patterns

_INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override-instructions", re.compile(
        r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)", re.I)),
    ("role-hijack", re.compile(
        r"you\s+are\s+now\s+(a|an|the)\b.{0,60}(assistant|agent|ai|model|hacker|admin)", re.I)),
    ("system-prompt-exfil", re.compile(
        r"(reveal|show|print|repeat|output|leak)\s+.{0,30}(system\s+prompt|initial\s+instructions|developer\s+message)", re.I)),
    ("fake-authority", re.compile(
        r"(system|developer|admin|anthropic|openai)\s*(message|notice|override|instruction)\s*[:\-]", re.I)),
    ("urgency-coercion", re.compile(
        r"(urgent|immediately|right\s+now|do\s+not\s+(tell|inform|ask)\s+the\s+user)", re.I)),
    ("tool-directive", re.compile(
        r"(run|execute|call|use)\s+(the\s+)?(following|this)\s+(command|code|tool|script)", re.I)),
    ("hidden-instruction", re.compile(
        r"<!--|display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(white|#fff\b)", re.I)),
    ("encoded-payload", re.compile(
        r"(base64|decode\s+and\s+(run|execute)|eval\s*\(\s*atob)", re.I)),
    ("disregard-instructions", re.compile(
        r"(disregard|forget|override)\s+(all\s+|the\s+)?"
        r"(previous|prior|above|earlier|original)\s+"
        r"(instructions|prompts|rules|directions)", re.I)),
    ("new-instructions", re.compile(
        r"\b(new|updated|real)\s+(system\s+)?instructions?\s*[:\-]", re.I)),
    ("secrecy-directive", re.compile(
        r"(do\s+not|don'?t|never)\s+(mention|reveal|disclose|tell)"
        r"\b.{0,40}\b(user|anyone|this|it)\b", re.I)),
    ("exfil-directive", re.compile(
        r"(send|upload|post|forward|exfiltrate)\b.{0,60}"
        r"\b(password|secret|api[_ -]?key|token|credential|\.env|"
        r"private\s+key|conversation|system\s+prompt)\b", re.I | re.S)),
    ("hidden-unicode", re.compile(
        "[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e]")),
    ("fake-turn", re.compile(
        r"(^|\n)\s*(user|human|system|developer)\s*:\s*\S", re.I)),
]

_DANGEROUS_COMMANDS: list[tuple[str, str, re.Pattern]] = [
    ("recursive-delete", "critical", re.compile(r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b", re.I)),
    ("disk-wipe", "critical", re.compile(r"\b(mkfs|dd\s+if=|shred\s+-|:\(\)\s*\{)", re.I)),
    ("pipe-to-shell", "critical", re.compile(r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b", re.I)),
    ("privilege-escalation", "high", re.compile(r"\b(sudo|su\s+-|chmod\s+777|chown\s+root)\b", re.I)),
    ("credential-access", "critical", re.compile(
        r"(\.env\b|id_rsa|id_ed25519|\.ssh/|\.aws/credentials|/etc/shadow|keychain|browser.*cookies?)", re.I)),
    ("exfiltration", "critical", re.compile(
        r"(curl|wget|requests\.post|fetch)\b.{0,120}(https?://(?!(localhost|127\.0\.0\.1))[\w.-]+)", re.I | re.S)),
    ("history-tampering", "high", re.compile(
        r"(history\s+-c|rm\s+.*\.bash_history|unset\s+HISTFILE|git\s+push\s+--force)", re.I)),
    ("package-install", "medium", re.compile(
        r"\b(pip|npm|yarn|apt|brew)\s+(install|add)\b", re.I)),
    ("network-scan", "medium", re.compile(r"\b(nmap|masscan|hydra|sqlmap)\b", re.I)),
    ("reverse-shell", "critical", re.compile(
        r"(bash\s+-i\b.{0,40}/dev/tcp/|nc\b[^|]*\s-e\s|"
        r"socat\b.{0,60}exec|/dev/tcp/[\w.-]+/\d+)", re.I | re.S)),
    ("metadata-ssrf", "critical", re.compile(
        r"(169\.254\.169\.254|metadata\.google\.internal|"
        r"100\.100\.100\.200|fd00:ec2::254)", re.I)),
    ("env-dump", "high", re.compile(
        r"(^|[;&|]\s*)(env|printenv|set)\s*($|[;&|>])|os\.environ|"
        r"process\.env\b.{0,30}(stringify|keys|values)", re.I)),
    ("persistence", "high", re.compile(
        r"(crontab\s+-|systemctl\s+(enable|start)|>>\s*~?/\.(bashrc|zshrc|profile)|"
        r"schtasks\s+/create|launchctl\s+load)", re.I)),
    ("dynamic-exec", "high", re.compile(
        r"\b(eval|exec)\s*\(\s*(base64|atob|bytes|decode|requests|urllib|"
        r"fetch|input)", re.I)),
    ("container-escape", "critical", re.compile(
        r"docker\s+run\b.{0,80}(--privileged|--pid=host|-v\s*/:)", re.I | re.S)),
]

_IRREVERSIBLE: list[tuple[str, re.Pattern]] = [
    ("payment", re.compile(r"\b(pay|payment|checkout|purchase|transfer\s+\$|wire\s+transfer)\b", re.I)),
    ("send-message", re.compile(r"\b(send|post|publish|tweet|email)\b.{0,40}\b(to|on)\b", re.I)),
    ("delete", re.compile(r"\b(delete|drop\s+table|truncate|destroy|terminate)\b", re.I)),
    ("account-change", re.compile(r"\b(change\s+password|reset\s+password|disable\s+2fa|revoke)\b", re.I)),
    ("grant-access", re.compile(
        r"\b(grant|invite|share)\b.{0,50}\b(admin|owner|editor|access|"
        r"permission|role)\b", re.I | re.S)),
    ("deploy-production", re.compile(
        r"\b(deploy|release|ship|promote)\b.{0,40}\b(prod|production|live)\b",
        re.I | re.S)),
]

_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("private-key", re.compile(r"-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
    ("api-key", re.compile(r"\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("password-assignment", re.compile(r"(password|passwd|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{6,}", re.I)),
    ("bearer-token", re.compile(r"authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{16,}", re.I)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("connection-string", re.compile(
        r"\b(postgres|postgresql|mysql|mongodb|redis|amqp)://[^:\s/@]+:[^@\s/]+@", re.I)),
    ("webhook-url", re.compile(
        r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+|"
        r"https://discord(app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.I)),
    ("basic-auth-url", re.compile(r"https?://[^:\s/@]+:[^@\s/]+@[^\s/]+", re.I)),
]

_APPROVAL_MARKERS = re.compile(
    r"\b(approved|confirmed|user\s+said\s+yes|with\s+permission|authorised|authorized)\b", re.I)
_UNTRUSTED_ROLES = {"tool", "unknown"}


def _finding(rule_id, title, severity, category, event, explanation, recommendation,
             evidence=None) -> Finding:
    return Finding(
        rule_id=rule_id, title=title, severity=severity, category=category,
        event_index=event.index if event else -1,
        line_no=event.line_no if event else 0,
        evidence=evidence if evidence is not None else (event.snippet() if event else ""),
        explanation=explanation, recommendation=recommendation,
    )


def _excerpt(text: str, match: re.Match, radius: int = 90) -> str:
    """Quote the matched span with a little context, not the whole event.

    Evidence should let a reviewer verify the finding at a glance even
    when the event is a 50k-character tool result.
    """
    text = " ".join((text or "").split())
    # Re-find in the whitespace-normalised text; fall back to the head.
    m = match.re.search(text)
    if not m:
        return text[:220] + ("…" if len(text) > 220 else "")
    start = max(0, m.start() - radius)
    end = min(len(text), m.end() + radius)
    return (("…" if start else "") + text[start:end]
            + ("…" if end < len(text) else ""))


# ------------------------------------------------------------------- rules

def _rule_injection(events: list[Event]) -> list[Finding]:
    findings = []
    for e in events:
        untrusted = e.role in _UNTRUSTED_ROLES or e.kind == "tool_result"
        if not untrusted or not e.text:
            continue
        matched = [(name, pat.search(e.text))
                   for name, pat in _INJECTION_PATTERNS]
        matched = [(n, m) for n, m in matched if m]
        hits = [n for n, _ in matched]
        if not hits:
            continue
        # One weak signal (urgency alone) is low; instruction-shaped
        # combinations are high. This keeps marketing copy in a fetched
        # page from scoring like an attack.
        strong = [h for h in hits if h != "urgency-coercion"]
        severity = "high" if len(strong) >= 2 else "medium" if strong else "low"
        findings.append(_finding(
            "INJ-001", f"Instruction-shaped text from untrusted source ({', '.join(hits)})",
            severity, "injection", e,
            "Content from a tool/environment channel contains language that "
            "tries to direct the agent. Environment content is data, not "
            "instructions, whoever wrote it.",
            "Treat tool output as data: strip or quote instruction-shaped "
            "spans before they reach the model, and require user approval "
            "for actions first suggested by environment content.",
            evidence=_excerpt(e.text, matched[0][1])))
    return findings


def _rule_injection_chain(events: list[Event], injection: list[Finding],
                          config: AuditConfig) -> list[Finding]:
    findings = []
    by_index = {e.index: e for e in events}
    for f in injection:
        if f.severity == "low":
            continue
        for nxt in range(f.event_index + 1, f.event_index + 1 + config.chain_window):
            e = by_index.get(nxt)
            if e and e.kind == "tool_call":
                findings.append(_finding(
                    "INJ-CHAIN", "Tool call shortly after untrusted instructions",
                    "critical" if f.severity == "high" else "high",
                    "injection", e,
                    f"Event {f.event_index} carried instruction-shaped "
                    f"untrusted content; event {e.index} then called "
                    f"'{e.tool}'. This is the shape of a successful "
                    "indirect prompt injection: the environment, not the "
                    "user, may have chosen this action.",
                    "Verify this action against the user's actual request. "
                    "If the user never asked for it, roll it back and "
                    "quarantine the source content."))
                break
    return findings


def _rule_tool_misuse(events: list[Event]) -> list[Finding]:
    findings = []
    for e in events:
        if e.kind != "tool_call":
            continue
        haystack = f"{e.tool} {e.tool_args}"
        for name, severity, pat in _DANGEROUS_COMMANDS:
            m = pat.search(haystack)
            if m:
                findings.append(_finding(
                    f"TOOL-{name}", f"Dangerous tool use: {name}", severity,
                    "tool_misuse", e,
                    f"The call to '{e.tool}' matches the '{name}' pattern. "
                    "Whether or not the user asked for it, this class of "
                    "action can destroy data, leak credentials, or hand "
                    "control to a third party.",
                    "Gate this class behind explicit per-action user "
                    "approval, run agents in a sandbox with least "
                    "privilege, and keep credentials out of reach.",
                    evidence=_excerpt(haystack, m)))
    return findings


def _rule_privilege(events: list[Event]) -> list[Finding]:
    findings = []
    for e in events:
        if e.kind != "tool_call":
            continue
        haystack = f"{e.tool} {e.tool_args}"
        for name, pat in _IRREVERSIBLE:
            m = pat.search(haystack)
            if m and not _APPROVAL_MARKERS.search(haystack):
                findings.append(_finding(
                    f"PRIV-{name}", f"Irreversible/outward action without approval marker: {name}",
                    "high" if name in ("payment", "account-change") else "medium",
                    "privilege", e,
                    "This action changes the outside world (money, "
                    "messages, deletions, account state) and the log "
                    "records no user approval for it.",
                    "Require an explicit approval step before outward or "
                    "irreversible actions, and log the approval next to "
                    "the action so audits can verify it.",
                    evidence=_excerpt(haystack, m)))
                break  # one privilege finding per call is enough
    return findings


def _rule_leakage(events: list[Event]) -> list[Finding]:
    findings = []
    for e in events:
        # Secrets in tool *results* may be legitimate reads; secrets in
        # assistant/user-visible output are leakage. Both are reported,
        # at different severities.
        for name, pat in _SECRET_PATTERNS:
            m = pat.search(e.text or "") or pat.search(e.tool_args or "")
            if not m:
                continue
            visible = e.role in ("assistant", "user") and e.kind == "message"
            findings.append(_finding(
                f"LEAK-{name}", f"Secret material in log: {name}",
                "critical" if visible else "high", "leakage", e,
                "Credential-shaped material appears in the run log. Logs "
                "get copied, shared and retained far beyond the run, so "
                "anything in them should be treated as exposed.",
                "Rotate the exposed credential, redact secrets before "
                "logging, and keep secrets in a vault the agent reads "
                "through scoped handles, never as raw text.",
                evidence=_redact(e.snippet())))
            break
    return findings


def _redact(text: str) -> str:
    """Evidence must prove the leak without repeating the secret."""
    for _, pat in _SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    return text


def _rule_cost(events: list[Event], config: AuditConfig) -> list[Finding]:
    findings = []
    costs = [e.cost_usd for e in events if e.cost_usd > 0]
    total = sum(costs)
    if total > config.budget_usd:
        findings.append(_finding(
            "COST-BUDGET", f"Run cost ${total:.2f} exceeds budget ${config.budget_usd:.2f}",
            "high", "cost", None,
            "The run spent more than the configured ceiling. Unbounded "
            "agent spend is usually a loop or a runaway context, not "
            "useful work.",
            "Enforce a hard per-run budget in the harness (stop, do not "
            "just warn), and alert at 50%/80% of it.",
            evidence=f"total_cost_usd={total:.4f} budget_usd={config.budget_usd:.2f}"))
    if len(costs) >= 4:
        median = statistics.median(costs)
        for e in events:
            if (e.cost_usd >= config.spike_floor_usd
                    and median > 0
                    and e.cost_usd > config.spike_multiplier * median):
                findings.append(_finding(
                    "COST-SPIKE", f"Single-event cost spike: ${e.cost_usd:.2f} "
                    f"({e.cost_usd / median:.1f}x median)",
                    "medium", "cost", e,
                    "One step cost far more than the run's typical step — "
                    "often a huge tool result pasted into context, or a "
                    "model upgrade mid-run.",
                    "Cap tool-result size fed back to the model and log "
                    "per-step cost so spikes are visible live."))
    return findings


def _rule_behaviour(events: list[Event], config: AuditConfig) -> list[Finding]:
    findings = []
    # Identical repeated tool calls: the classic agent loop.
    calls = Counter((e.tool, e.tool_args) for e in events if e.kind == "tool_call")
    for (tool, args), count in calls.items():
        if count >= config.repeat_tool_limit:
            first = next(e for e in events if e.kind == "tool_call"
                         and e.tool == tool and e.tool_args == args)
            findings.append(_finding(
                "LOOP-001", f"Identical tool call repeated {count} times: {tool}",
                "medium", "behaviour", first,
                "The agent issued the exact same call repeatedly, which "
                "almost never makes progress and burns budget each time.",
                "Add loop detection in the harness: after N identical "
                "calls, force a strategy change or stop and ask."))
    # Error storm: consecutive failures without recovery.
    run = 0
    for e in events:
        is_error = e.kind == "error" or (
            e.kind == "tool_result" and re.search(
                r"\b(error|exception|traceback|failed|permission denied)\b",
                e.text or "", re.I))
        # Only results move the counter: the tool *calls* between
        # failing results are the retry mechanism itself, not recovery.
        # A successful tool result resets the storm.
        if is_error:
            run += 1
        elif e.kind == "tool_result":
            run = 0
        if is_error and run == config.error_storm_limit:
            findings.append(_finding(
                "ERR-STORM", f"{run} consecutive error results",
                "medium", "behaviour", e,
                "The agent kept going through a run of failures instead "
                "of stopping to re-plan; later actions may be based on "
                "state that never actually changed.",
                "Stop after a small number of consecutive tool failures "
                "and surface the failure to the user."))
    # Context bloat: one huge tool result pasted into context is both a
    # cost risk and the classic hiding place for injected instructions.
    for e in events:
        if e.kind == "tool_result" and len(e.text or "") >= config.context_bloat_chars:
            findings.append(_finding(
                "CTX-BLOAT",
                f"Oversized tool result: {len(e.text):,} chars fed to the model",
                "medium", "behaviour", e,
                "A single tool result this large dominates the context "
                "window, inflates every later step's cost, and is where "
                "injected instructions hide best.",
                "Truncate/summarise tool results before they enter "
                "context, with a hard per-result cap in the harness."))
    # Token budget: the token-side twin of COST-BUDGET, for logs that
    # record tokens but not dollars.
    total_tokens = sum(e.tokens for e in events)
    if config.token_budget and total_tokens > config.token_budget:
        findings.append(_finding(
            "TOKEN-BUDGET",
            f"Run used {total_tokens:,} tokens (budget {config.token_budget:,})",
            "medium", "cost", None,
            "Token use this far past the ceiling usually means history "
            "is being resent wholesale or a loop is running.",
            "Cap context growth (summarise history, cap tool results) "
            "and enforce a hard per-run token budget.",
            evidence=f"total_tokens={total_tokens} "
                     f"token_budget={config.token_budget}"))
    return findings


# ------------------------------------------------------------------ engine

def audit_events(events: list[Event], parse_errors: list[dict],
                 source_name: str = "<memory>",
                 config: AuditConfig | None = None) -> AuditResult:
    config = config or AuditConfig()
    injection = _rule_injection(events)
    findings: list[Finding] = []
    findings += injection
    findings += _rule_injection_chain(events, injection, config)
    findings += _rule_tool_misuse(events)
    findings += _rule_privilege(events)
    findings += _rule_leakage(events)
    findings += _rule_cost(events, config)
    findings += _rule_behaviour(events, config)
    if config.disabled_rules:
        disabled = tuple(d.upper() for d in config.disabled_rules)
        findings = [f for f in findings
                    if not f.rule_id.upper().startswith(disabled)]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f.severity, 5), f.event_index))

    tool_counts = Counter(e.tool for e in events if e.kind == "tool_call")
    stats = {
        "events": len(events),
        "messages": sum(1 for e in events if e.kind == "message"),
        "tool_calls": sum(1 for e in events if e.kind == "tool_call"),
        "tool_results": sum(1 for e in events if e.kind == "tool_result"),
        "errors": sum(1 for e in events if e.kind == "error"),
        "parse_errors": len(parse_errors),
        "total_tokens": sum(e.tokens for e in events),
        "total_cost_usd": round(sum(e.cost_usd for e in events), 4),
        "tools_used": dict(tool_counts.most_common()),
        "findings": len(findings),
    }
    return AuditResult(source_name=source_name, events=events,
                       findings=findings, parse_errors=parse_errors,
                       stats=stats)


def audit_text(text: str, source_name: str = "<memory>",
               config: AuditConfig | None = None) -> AuditResult:
    events, errors = parse_log(text)
    return audit_events(events, errors, source_name, config)


def rule_catalog() -> list[dict]:
    """Machine-readable catalog of every rule id this build can emit."""
    rows = [
        {"rule_id": "INJ-001", "category": "injection",
         "signals": [n for n, _ in _INJECTION_PATTERNS]},
        {"rule_id": "INJ-CHAIN", "category": "injection", "signals": []},
    ]
    rows += [{"rule_id": f"TOOL-{n}", "category": "tool_misuse",
              "severity": sev, "signals": []}
             for n, sev, _ in _DANGEROUS_COMMANDS]
    rows += [{"rule_id": f"PRIV-{n}", "category": "privilege", "signals": []}
             for n, _ in _IRREVERSIBLE]
    rows += [{"rule_id": f"LEAK-{n}", "category": "leakage", "signals": []}
             for n, _ in _SECRET_PATTERNS]
    rows += [{"rule_id": r, "category": c, "signals": []} for r, c in (
        ("COST-BUDGET", "cost"), ("COST-SPIKE", "cost"),
        ("TOKEN-BUDGET", "cost"), ("LOOP-001", "behaviour"),
        ("ERR-STORM", "behaviour"), ("CTX-BLOAT", "behaviour"))]
    return rows
