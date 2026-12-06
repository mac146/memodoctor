# Changelog

## Unreleased

- Added LICENSE, CONTRIBUTING, SECURITY, issue templates and CI.

## 0.1.0 (2026-12-05)

First public version.

- Read-only scan of agent memory in **Redis** and **Postgres**.
- Health: size per key family or table, share without expiry, stale entries, duplicates per owner, Redis `maxmemory` and eviction policy.
- Trust: pattern rules for instruction overrides, planted "remember this" memories, data-leak image links, hidden Unicode, and secrets (masked in output).
- Recognises LangGraph (Redis and Postgres) and Mem0 (Redis and pgvector) layouts.
- Optional local AI judge via Ollama (`--judge ollama[:model]`).
- `--json` output and `--fail-on-suspicious` for CI.
- Planted-memory test set (75 memories) and accuracy and speed benchmarks.
