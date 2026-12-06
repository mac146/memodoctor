# Changelog

## Unreleased

- Renamed from memdoctor to memxray (the name memdoctor was already taken on PyPI). The GitHub repo moved from mac146/memodoctor to mac146/memxray; old links redirect.

- Added LICENSE, CONTRIBUTING, SECURITY, issue templates and CI.
- New hygiene check "not a user fact": flags memories that look like tool output, job receipts, assistant self-narration or pasted documents (shown under Health, in `--json` as `not_facts`; never makes a memory suspicious). Similar receipts that differ only in numbers are grouped. Based on what a production Mem0 user found in their store.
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
