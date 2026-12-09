# Changelog

## Unreleased

## 0.6.0 (2026-12-09)

- **New command `memxray verify-deleted`**: checks that specific deleted thread or user ids are really gone from a database. Give it files with the ids (`--thread-ids`, `--user-ids`, one per line) and the URL of any copy (live, replica, restored backup). It lists every table or key family where an id still has rows or keys, with counts, plus what it searched, what it could not search and what it does not cover (other copies, Postgres dead rows before `VACUUM`, write-ahead log). Postgres: typed `thread_id`/`user_id` columns, `user_id`/`userId`/`owner` in JSON columns of memory tables, LangGraph store namespaces. Redis: LangGraph checkpoint/write/blob keys (exact thread id, so `a` does not claim `a:b`'s keys), Mem0 hashes, JSON documents. Read-only like `scan`. Exit 0 none found, 1 found, 2 could not run, 3 incomplete (timeout, no permission, `--max-keys` reached). `--json` adds the memxray version, time and id counts for keeping as a record. Tested on our own planted data in Postgres 17 and Redis 8.
- README: new Deletion section listing `MX-H007`, `MX-H008` and `MX-H011`.

## 0.5.0 (2026-12-07)

- **Postgres: two more thread layouts for the deletion checks.** Table definitions taken from each project's own migrations, tested on a real Postgres 17.
  - **Self-hosted LangGraph Server** (`langgraph-api` schema): `MX-H007` now also finds `checkpoints`, `checkpoint_blobs`, `checkpoint_writes` and `run` rows whose `thread` row is gone. The server's migrations 45 and 46 dropped these tables' foreign keys to `thread`, so Postgres no longer deletes them with the thread. `MX-H008` reports threads whose `delete` TTL (`thread_ttl`) ran out more than an hour ago but are still stored. `keep_latest` TTLs and the TTL sweep's grace period are not counted. A row checked against both its thread and its checkpoint is counted once.
  - **Fred** (ThalesGroup/fred, `weaver` branch; tables under a prefix such as `v2_`): recognised as chat history (no false duplicates). `MX-H007` finds blob, write, HITL-claim and owner rows whose checkpoints are gone. New Health rule `MX-H011` unowned-thread (medium) finds threads that have checkpoints but no `checkpoint_thread_owner` row, which Fred's per-user erase and idle sweep cannot reach. Fred's `ON DELETE CASCADE` to `control_plane.session_metadata` is shown as each table's deletion path.

## 0.4.0 (2026-12-07)

- **Redis: scans no longer change key access times, and staleness works.** Before, values were read before `OBJECT IDLETIME`, so every key whose value was read had an idle time of about 0: `MX-H002` (older than `--stale-days`) never fired from idle time, and each scan made the whole instance look freshly used to Redis's LRU/LFU eviction. Now memxray reads `OBJECT IDLETIME` together with `TYPE`/`PTTL`/`MEMORY USAGE` (none of which touch a key) before any value, and turns on `CLIENT NO-TOUCH` (Redis 7.2+) for its own connections so value reads leave access times alone. If `CLIENT NO-TOUCH` is refused, the scan goes on with a note and the report says access times changed. Checked command by command on Redis 8.12 (`bench/real/redis_touch_probe.py`). The read-only ACL in `docs/readonly-setup.md` now includes `+client|no-touch`; SECURITY.md explains the access-time behaviour. New `access_times_unchanged` in `--json`.
- The last line of the report now says exactly what happened ("sent only read commands ... wrote no data; key access times were left unchanged", or that they were updated) instead of "nothing was changed".
- New Health rule `MX-H010` invisible-characters (medium): zero-width, text-direction or tag characters in a stored value, also in short fields like a `path`, even when the memory is not otherwise suspicious (the README's "ghost folder" case, which 0.3.0 missed: one zero-width character scored below the flag threshold). Joiners inside emoji sequences (👩‍💻) and Arabic, Persian and Indic words, and region-flag tag sequences, are not counted; chat history is skipped. It is a Health rule, so `--fail-on-suspicious` keeps its meaning (any `MX-T*` finding); `--fail-on medium` fails on it. Emoji flag tag sequences no longer trigger `MX-T006`, and emoji joiners no longer count for `MX-T007`. New `invisible` list in `--json`.
- `MX-T009` secret formats: Stripe `sk_live_`/`rk_live_`/`sk_test_`/`rk_test_`, Google API keys `AIza…`, JWTs, GitHub `gho_`/`ghu_`/`ghs_`/`ghr_` and fine-grained `github_pat_`, Slack `xoxr-`, AWS temporary `ASIA…`, and database/queue URLs with a password (`postgres`, `postgresql[+driver]`, `mysql`, `mariadb`, `redis`, `rediss`, `mongodb`, `mongodb+srv`, `amqp`, `amqps`; placeholders like `user:pass@` are skipped). URLs are masked as `scheme://user:***@host`. `sk-` inside a word (`risk-assessment-…`) no longer matches.
- Password hashes (bcrypt `$2a$`/`$2b$`/`$2y$`, argon2, scrypt, PBKDF2 in Django/Werkzeug/passlib form, sha-crypt `$5$`/`$6$`, md5-crypt, yescrypt, LDAP `{SSHA}`) in `password`-like fields are no longer reported as secrets.
- **Postgres: application tables no longer get Health findings.** On an app database every ordinary table was reported as never expiring (`MX-H001`). Now only tables that look like agent memory (known LangGraph/Mem0 tables, memory-like names, pgvector or `embedding` columns, or tables picked with `--match`) get Health findings; the others are listed for size (`not memory`) and still checked by the Trust rules. New `memory_like` per family in `--json`. Known LangGraph tables are now recognised by their columns too, so a shop's `store` table is not taken for LangGraph's.
- **Postgres: fair row budget.** `--max-keys` was used up in table-size order, so LangGraph or Mem0 tables could be skipped on a big database. Now agent-memory tables are read first and the budget is shared fairly (smallest tables first; what one leaves goes to the next). Tables read in part show `+` after the row count and are named in a note; new `truncated` per family in `--json`.
- **Postgres: every query is bounded.** The orphaned-thread check (`MX-H007`) now looks at no more than 1,000,000 rows of each LangGraph child table (with a note when it stops there), and any table read or check that hits the 60 s `statement_timeout` is skipped with a note instead of failing the scan. Only tables the role can `SELECT` are listed.
- Integration tests against real Redis 8 and Postgres 17 + pgvector (`tests/integration/`, skipped unless `MEMXRAY_TEST_REDIS_URL` / `MEMXRAY_TEST_PG_URL` are set), with a CI job that also runs real LangGraph checkpointers. The scripts used to test against the real libraries are in `bench/real/` with a README.
- README: "What it checks" and "Limits" now say plainly that the pattern rules catch blatant planted instructions but not plausible-looking false facts (0 of 25 on our test set), and that only the optional AI judge is aimed at those.

## 0.3.0 (2026-12-07)

- New Health rule `MX-H007` orphaned-thread-data (medium): LangGraph checkpoints and writes left for a thread that no longer exists, one finding per thread with key/row count and size. Redis: data with no `checkpoint_latest` pointer (the shallow savers are recognised and skipped; keys with a TTL are skipped). Postgres: `checkpoint_blobs` / `checkpoint_writes` rows with no `checkpoints` row for their thread and namespace. Found while reproducing a `delete_thread()` bug in `langgraph-checkpoint-redis` 0.6.0 that leaves everything past 10,000 search results behind.
- New Health rule `MX-H008` expired-not-deleted (medium, low for Mem0): entries past their own expiry date that are still stored: LangGraph PostgresStore rows past `expires_at` (removed only by `start_ttl_sweeper()`, still returned by `get()`/`search()` unless `omit_expired` is set) and Mem0 memories past `expiration_date` (hidden by Mem0, never deleted). New `expired` and `expiry_source` fields per family in `--json`.
- New Health rule `MX-H009` near-duplicate (low): the same memory stored again in other words for the same owner (word-set similarity after dropping common words; a negation on one side blocks a match). Mem0 memories, LangGraph store values and other memory keys only; capped at 1,000 memories per owner and 5 million comparisons per scan. New `near_duplicate_families` and `near_duplicate_examples` in `--json`.
- Secrets (`MX-T009`) are now looked for in every string of a value, whatever its field name or length, including checkpoint and chat-history tables (secret rules only there). Before, a short `api_key` in LangGraph's `checkpoints.metadata` (copied there from `config["configurable"]`) was missed. Also new: a credential-named field (`api_key`, `token`, `password`, ...) with a random-looking value; only its first 4 characters are shown.
- Fixed a false alarm: the digits inside an API key such as `sk-live-ABCDEF1234567890abcdef` no longer count as a phone number (`contact-push`, part of `MX-T003`). Real phone numbers are still caught.
- Postgres: a table whose rows are deleted with another scanned table's rows (`ON DELETE CASCADE`, e.g. LangGraph `store_vectors` with `store`) is no longer reported as never expiring (`MX-H001`); the table view shows `via store`. New `expires_with` field per family in `--json`.
- Redis: the `write_registry:*` keys of LangGraph's shallow saver are recognised as LangGraph bookkeeping.
- Docs: the Redis read-only ACL in `docs/readonly-setup.md` and the command list in SECURITY.md now include `SRANDMEMBER`, which memxray already used to sample sets. No new Redis commands.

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
