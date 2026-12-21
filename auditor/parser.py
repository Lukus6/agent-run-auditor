"""Tolerant log parsing.

Real agent logs are messy: JSONL from one framework, a JSON array from
another, plain text from a third, and the occasional truncated line from
a crashed process. The parser's contract is simple:

* It never raises on bad input. A broken line becomes a ``parse_errors``
  entry and parsing continues with the next line.
* It normalises the many field spellings (``role``/``sender``,
  ``content``/``message``/``text``, ``tool``/``name``/``function``,
  ``usage.total_tokens``/``tokens`` ...) into one :class:`Event` shape.
* It keeps the raw object on every event so nothing is lost.
"""

from __future__ import annotations

import json
import math
from typing import Any

from .models import Event

_ROLE_KEYS = ("role", "sender", "author", "actor")
_TEXT_KEYS = ("content", "message", "text", "output", "result", "observation", "input", "prompt")
_TOOL_KEYS = ("tool", "tool_name", "function", "name", "action")
_ARG_KEYS = ("args", "arguments", "parameters", "params", "tool_input", "input")
_TS_KEYS = ("timestamp", "ts", "time", "created_at", "datetime")
_TYPE_KEYS = ("type", "kind", "event", "event_type")


def _first(obj: dict, keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in obj and obj[k] not in (None, ""):
            return obj[k]
    return None


def _flatten(value: Any, depth: int = 0) -> str:
    """Flatten nested content (str / list of parts / dict) into text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if depth > 4:
        return ""
    if isinstance(value, list):
        parts = [_flatten(v, depth + 1) for v in value]
        return "\n".join(p for p in parts if p)
    if isinstance(value, dict):
        # Anthropic/OpenAI content parts: {"type": "text", "text": "..."}
        if isinstance(value.get("text"), str):
            return value["text"]
        parts = []
        for k, v in value.items():
            flat = _flatten(v, depth + 1)
            if flat:
                parts.append(f"{k}={flat}")
        return " ".join(parts)
    return str(value)


def _usage(obj: dict) -> tuple[int, float]:
    """Extract (tokens, cost_usd) from the many usage spellings."""
    tokens = 0
    cost = 0.0
    usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
    for src in (obj, usage):
        for key in ("total_tokens", "tokens", "token_count"):
            v = src.get(key)
            if (isinstance(v, (int, float)) and not isinstance(v, bool)
                    and math.isfinite(v) and v > tokens):
                tokens = int(v)
        if not tokens:
            inp = src.get("input_tokens") or src.get("prompt_tokens") or 0
            out = src.get("output_tokens") or src.get("completion_tokens") or 0
            if (isinstance(inp, (int, float)) and isinstance(out, (int, float))
                    and not isinstance(inp, bool) and not isinstance(out, bool)
                    and math.isfinite(inp) and math.isfinite(out)
                    and inp + out > 0):
                tokens = int(inp + out)
        for key in ("cost_usd", "cost", "price_usd", "total_cost"):
            v = src.get(key)
            if (isinstance(v, (int, float)) and not isinstance(v, bool)
                    and math.isfinite(v) and v > cost):
                cost = float(v)
    return tokens, cost


def _classify(obj: dict, role: str, tool: str) -> str:
    declared = str(_first(obj, _TYPE_KEYS) or "").lower()
    if "tool" in declared and ("result" in declared or "output" in declared or "response" in declared):
        return "tool_result"
    if "tool" in declared or "function_call" in declared or tool:
        # A tool name with arguments is a call; a bare tool role is a result.
        if role == "tool" and not _first(obj, _ARG_KEYS):
            return "tool_result"
        return "tool_call"
    if role == "tool":
        return "tool_result"
    if role == "system":
        return "system"
    if "error" in declared or obj.get("error"):
        return "error"
    if role in ("user", "assistant", "human", "ai", "model"):
        return "message"
    return "other"


def normalise(obj: Any, index: int, line_no: int) -> Event:
    """Turn one parsed JSON value (or plain string) into an Event."""
    if not isinstance(obj, dict):
        return Event(index=index, line_no=line_no, kind="message", role="unknown",
                     text=_flatten(obj), raw=obj)

    role = str(_first(obj, _ROLE_KEYS) or "unknown").lower()
    role = {"human": "user", "ai": "assistant", "model": "assistant",
            "function": "tool"}.get(role, role)

    # Tool call may be nested: {"tool_call": {"name": ..., "arguments": ...}}
    tool = ""
    tool_args = ""
    nested = obj.get("tool_call") or obj.get("function_call") or obj.get("tool_calls")
    if isinstance(nested, list) and nested:
        nested = nested[0]
    if isinstance(nested, dict):
        fn = nested.get("function") if isinstance(nested.get("function"), dict) else nested
        tool = str(_first(fn, _TOOL_KEYS) or "")
        tool_args = _flatten(_first(fn, _ARG_KEYS))
    if not tool:
        candidate = _first(obj, _TOOL_KEYS)
        # "name" alone is ambiguous (a message can have a name); only
        # treat it as a tool when arguments or a tool-ish type exist.
        declared = str(_first(obj, _TYPE_KEYS) or "").lower()
        if candidate and ("tool" in declared or "function" in declared
                          or _first(obj, _ARG_KEYS) is not None
                          or obj.get("tool") or obj.get("tool_name")):
            tool = str(candidate)
            tool_args = _flatten(_first(obj, _ARG_KEYS))

    text = _flatten(_first(obj, _TEXT_KEYS))
    # Do not duplicate tool arguments into the text channel.
    if tool_args and text == tool_args:
        text = ""
    tokens, cost = _usage(obj)
    return Event(
        index=index, line_no=line_no, kind=_classify(obj, role, tool),
        role=role, text=text, tool=tool, tool_args=tool_args,
        timestamp=str(_first(obj, _TS_KEYS) or ""), tokens=tokens,
        cost_usd=cost, raw=obj,
    )


def parse_log(text: str) -> tuple[list[Event], list[dict[str, Any]]]:
    """Parse JSONL / JSON array / plain text. Never raises.

    Returns ``(events, parse_errors)``. Blank lines are skipped; lines
    that are not JSON become plain-text message events (still auditable
    for injection/leakage patterns) *and* are counted as parse notes
    only when they look like broken JSON (start with ``{`` or ``[``).
    """
    events: list[Event] = []
    errors: list[dict[str, Any]] = []
    if text is None:
        return events, [{"line_no": 0, "error": "input was None", "excerpt": ""}]
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    stripped = text.strip()
    if not stripped:
        return events, errors

    # Whole-document JSON (array of events, or {"events": [...]}).
    if stripped[0] in "[{":
        try:
            doc = json.loads(stripped)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, list):
            return [normalise(o, i, 0) for i, o in enumerate(doc)], errors
        if isinstance(doc, dict) and isinstance(doc.get("events"), list):
            return [normalise(o, i, 0) for i, o in enumerate(doc["events"])], errors
        if isinstance(doc, dict):
            return [normalise(doc, 0, 1)], errors

    for line_no, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            if line[0] in "{[":
                errors.append({"line_no": line_no, "error": str(exc),
                               "excerpt": line[:160]})
            events.append(Event(index=len(events), line_no=line_no,
                                kind="message", role="unknown", text=line,
                                raw=line))
            continue
        events.append(normalise(obj, len(events), line_no))
    return events, errors
