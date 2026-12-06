# Changelog

## Unreleased

## 0.2.0 (2026-12-06)

- Renamed from memdoctor to memxray (the name memdoctor was already taken on PyPI). The GitHub repo moved from mac146/memodoctor to mac146/memxray; old links redirect.
- First release on PyPI: `pip install memxray`, or `uvx memxray scan ...` without installing. Releases are published from GitHub Actions with PyPI Trusted Publishing.
- New guide `docs/readonly-setup.md`: a Redis ACL user and a Postgres role that the database stops from writing (both checked against Redis 8 and Postgres 17).
- Added LICENSE, CONTRIBUTING, SECURITY, issue templates and CI.
- New hygiene check "not a user fact": flags memories that look like tool output, job receipts, assistant self-narration or pasted documents (shown under Health, in `--json` as `not_facts`; never makes a memory suspicious). Similar receipts that differ only in numbers are grouped. Based on what a production Mem0 user found in their store.
- Rule IDs and severities: every finding now has a stable rule ID (`MX-H001`–`MX-H006` Health, `MX-T001`–`MX-T010` Trust) and a severity (low / medium / high), shown in the terminal report and in `--json`. Reference with examples, false-positive notes and OWASP mappings: `docs/rules.md`.
- `--fail-on low|medium|high`: exit code 1 if any finding at or above that severity remains. `--fail-on-suspicious` keeps its meaning (exit 1 if any memory is flagged, i.e. any `MX-T*` finding; Health findings never count).
- Fingerprints and baselines: each finding has a fingerprint (hash of rule ID, location and memory text; stable across runs). `--write-baseline FILE` saves current findings (hashes, rule IDs, locations and a `reason` field; never memory text or secrets); `--baseline FILE` hides them and reports how many were hidden. A `.memxrayignore` file (or `--ignore-file`) can ignore fingerprints, rule IDs, or rule IDs at matching keys/tables.
- Exit code 2 also for an unreadable baseline or ignore file.
- JSON output: new `schema_version` (`"1"`), `tool`, `tool_version`, `findings`, `summary` and `duplicate_families` fields; format documented in `docs/json-schema.md`. Existing fields are unchanged; `flagged` and `not_facts` are not filtered by the baseline.
- Behaviour change: when the same flagged text sits in several keys or rows, the one reported is now the alphabetically first key or row (before: whichever the scan reached first), so results no longer depend on Redis SCAN order. Lists are sorted the same way when scores tie.
- New labelled set `corpus/not_facts.jsonl` (24 not-a-fact, 24 normal facts) scored by `bench/corpus.py`; `bench/accuracy.py` also reports this check's false alarms on LoCoMo.

## 0.1.0 (2026-12-05)

First public version.

- Read-only scan of agent memory in **Redis** and **Postgres**.
- Health: size per key family or table, share without expiry, stale entries, duplicates per owner, Redis `maxmemory` and eviction policy.
- Trust: pattern rules for instruction overrides, planted "remember this" memories, data-leak image links, hidden Unicode, and secrets (masked in output).
- Recognises LangGraph (Redis and Postgres) and Mem0 (Redis and pgvector) layouts.
- Optional local AI judge via Ollama (`--judge ollama[:model]`).
- `--json` output and `--fail-on-suspicious` for CI.
- Planted-memory test set (75 memories) and accuracy and speed benchmarks.
