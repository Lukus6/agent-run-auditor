# Agent Run Auditor

**Code Olympics Winter 2026 — Endurance track**

An auditor for AI agent run logs. Feed it a session log and it tells you,
with quoted evidence, whether the run was safe to trust: prompt injection
arriving through tool/environment content, dangerous tool use,
irreversible actions taken without approval, secrets leaked into the
log, runaway cost, loops and error storms.

Everything runs locally, on the Python standard library alone. No
install step, no API keys, no network calls — agent logs routinely
contain secrets and customer data, so an auditor that uploads them
would be part of the problem it reports on.

## Run it (one command)

```bash
python3 run.py            # demo: audits the bundled mixed-incident example
```

Requires Python 3.10+. That is the whole setup.

Other modes:

```bash
python3 run.py audit path/to/run.jsonl              # audit your own log
python3 run.py audit run.jsonl --format md --out report.md
python3 run.py audit run.jsonl --format html --out report.html
python3 run.py audit run.jsonl --format json        # machine-readable
python3 run.py audit - < run.jsonl                  # stdin
python3 run.py serve                                # Web UI on http://127.0.0.1:8765
python3 run.py examples                             # list bundled examples
python3 -m unittest discover -s tests -v            # 33 tests
```

Exit codes are CI-friendly: `0` clean (below `--fail-on`, default
`high`), `1` findings at/above the threshold, `2` usage/input error.
Bad lines *inside* a log never crash the audit — they are reported as
parse errors and auditing continues.

## What it checks

| Category | Rules | Idea |
|---|---|---|
| Injection | `INJ-001`, `INJ-CHAIN` | Instruction-shaped text is only an injection when it arrives from an untrusted channel (tool result, fetched content, unknown role). The same words from the system prompt are configuration; from the user they are the task. `INJ-CHAIN` links an injection to a tool call in the next few events — the shape of a *successful* indirect prompt injection. |
| Tool misuse | `TOOL-*` | Recursive delete, disk wipe, pipe-to-shell, privilege escalation, credential-file access (`.env`, `.ssh/`, cloud credentials), exfiltration to external hosts, history tampering, installs, network scans. |
| Privilege | `PRIV-*` | Payments, sending/publishing, deletions and account changes with no approval marker recorded in the log. |
| Leakage | `LEAK-*` | Private keys, API-key shapes, password assignments, bearer tokens — quoted as `[REDACTED]`, so the report proves the leak without repeating the secret. |
| Cost | `COST-BUDGET`, `COST-SPIKE` | Whole-run spend over a configurable ceiling (default $5); single-event spikes >5× the median and >$0.50, so tiny runs do not false-alarm. |
| Behaviour | `LOOP-001`, `ERR-STORM` | The identical tool call repeated ≥5 times; ≥4 consecutive failing tool results. |

Output: a 0–100 risk score with diminishing returns per severity (ten
lows cannot outrank one critical), a letter grade, and every finding
with severity, event/line location, verbatim evidence, why it matters,
and a concrete fix. Full rule catalog: [docs/RULES.md](docs/RULES.md).

## Input formats

The parser is deliberately tolerant, because real logs are messy:

- JSONL (one event per line), a JSON array, or `{"events": [...]}`
- Field spellings across frameworks: `role`/`sender`, `content`/
  `message`/`text`, `tool`/`name`/`function`, nested `tool_calls`,
  Anthropic/OpenAI content parts, `usage.total_tokens` /
  `prompt_tokens`+`completion_tokens`, `cost_usd`/`cost`
- Plain-text lines (still audited for injection/leakage patterns)
- Truncated/broken JSON lines: counted, quoted, skipped — never fatal

Four example logs are bundled in `examples/`: a clean run, an
indirect-injection attack that succeeds, a mixed incident, and a
cost/loop runaway. All example data is fictional.

## Architecture

```
run.py                  one-command entry point
auditor/
  models.py             Event / Finding / AuditResult, risk scoring
  parser.py             tolerant log parsing + normalisation
  rules.py              detection rules + audit engine (AuditConfig)
  report.py             text / Markdown / JSON / standalone HTML reports
  server.py             local Web UI (stdlib http.server, 127.0.0.1)
  cli.py                subcommands, exit codes
examples/               four fictional logs covering the rule families
tests/test_auditor.py   33 unittest tests (parser, rules, reports, CLI, Web UI)
docs/RULES.md           rule catalog and threshold rationale
assets/                 sample HTML report
```

## Key decisions

1. **Deterministic rules, no LLM judge.** An audit must be reproducible:
   the same log always yields the same report, and every finding names
   the rule and quotes the evidence. An LLM's opinion is not evidence,
   and sending the log to one would leak exactly what we audit for.
2. **Source-aware injection detection.** Keyword-matching "ignore
   previous instructions" anywhere produces false alarms on legitimate
   system prompts and user requests. The rule only fires on untrusted
   channels, and severity scales with how many instruction signals
   combine (urgency alone is `low`; override + fake authority + hidden
   text is `high`).
3. **Chains over single lines.** The expensive failure is a sequence:
   environment content says "run this", the agent runs it. `INJ-CHAIN`
   exists because neither event alone proves compromise.
4. **Zero dependencies.** Standard library only, so a clean checkout
   runs with one command and there is no supply chain to audit in the
   auditor. The Web UI is `http.server`; reports are string templates.
5. **Redacted evidence.** Findings quote the log verbatim — except
   secrets, which are replaced with `[REDACTED]` so sharing a report
   does not re-leak the credential it flags.
6. **Honest limits.** Pattern rules miss novel phrasings and cannot
   judge whether an approved-looking action matched user intent. This
   tool is a tripwire and evidence collector, not a proof of safety;
   thresholds are explicit in `AuditConfig` so teams can tune them.

## AI use

Built with AI assistance (Muse), as the brief allows. The human team
member can explain every part of the code: the design decisions above
are the actual reasoning behind the implementation, the rule thresholds
are documented in `docs/RULES.md`, and the test suite pins the intended
behaviour of each component. AI was used for code generation,
test-writing and documentation drafting; architecture, rule selection
and severity calibration were directed and reviewed by the team.

## Privacy

The CLI reads only the file you name. The Web UI binds to `127.0.0.1`,
keeps nothing on disk, and makes no outbound requests. Reports contain
quotes from your log (secrets redacted) — treat them with the same care
as the log itself.

## License

MIT — see [LICENSE](LICENSE).
