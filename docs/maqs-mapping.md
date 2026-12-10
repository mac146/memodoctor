# memxray checks mapped to MAQS items

This page maps memxray's checks to items of the [Memory Architecture Quality Standard](https://github.com/alexk202/memory-architecture-standard) (MAQS) 1.11 for LLM assistants, so an auditor can see which item a memxray result can serve as evidence for.

How to read it:

- memxray is read-only. A finding shows the **state** of a store, not that a control is in place. Each entry maps to the **verification clause** of an item, never to its mechanism.
- A working check mapped to an item does not change or upgrade the item. This page is not part of the standard.
- memxray covers Postgres (including pgvector) and Redis, one database per run. It does not read SQLite, files, other vector stores, or anything outside the database it is pointed at.
- Every rule below has a test that plants the problem through the library's normal path and checks the finding fires, and a clean case that checks it does not ([rules reference](rules.md)).

Written against memxray 0.6.0 and MAQS 1.11 (repository state of 2026-12-07).

## Deletion

| MAQS item | memxray check | what the result shows | limits |
|---|---|---|---|
| Candidate C-2026-12-07-04 (deletion with verified absence) | `memxray verify-deleted URL --thread-ids FILE --user-ids FILE` | For each id that was asked to be deleted: every table or key family where it still has rows or keys, with counts. Also lists what was searched, what could not be searched and what is out of scope. Exit 0 none found, 1 found, 3 a check did not finish (then it never says "none found"). | Searches by **id, not content**: a summary, index or copy that holds the text without the id is not found. Only the database at the URL, at that moment; run it on each copy (replica, restored backup). Postgres dead rows before `VACUUM`, the write-ahead log and freed pages are not searched. |
| C4 (deletion reflected in derived representations, verified by set-difference) | `MX-H007` orphaned thread data | Child records (writes, blobs, runs, approval claims, owner rows) whose thread or checkpoint is gone, per thread, with counts. LangGraph on Redis and Postgres, self-hosted LangGraph Server, Fred. | A set-difference between layers. It does not see leftovers that still agree with each other; see the next section. |
| 0.5a (an invoked control must be able to fire) | `MX-H011` unowned thread (Fred) | Threads with checkpoints but no owner row, which Fred's per-user erase and idle sweep cannot reach. | Fred's table layout only. |
| 0.5a, C1 | `MX-H008` expired but not deleted | Entries past their own expiry date that are still stored: LangGraph PostgresStore with no TTL sweeper running, expired Mem0 memories, LangGraph Server threads more than an hour past a `delete` TTL. A declared expiry that nothing enforces. | Only where the expiry is stored in a known column or field. |
| I3 (restore drill) | `verify-deleted` on the restored copy, with the deletion journal | Whether a restore brought back ids that were deleted after the backup was taken. | Same as `verify-deleted` above. |

### Why a check against the deletion request is needed

`langgraph-checkpoint-redis` 0.6.0 (still the latest release; [langgraph-redis#280](https://github.com/redis-developer/langgraph-redis/issues/280)) finds a thread's keys with one search capped at 10,000 results and deletes only those. The cap is a fixed value in the code, with no setting and no paging. On a thread of 10,050 checkpoints, `delete_thread()` leaves 50 checkpoints, 50 writes and 50 write-index sets, and `list()` still returns 50 checkpoints. Those leftovers are source records and consistent with each other, so a source-versus-derived check (C4) comes back clean. Absence has to be checked against the ids that were asked to be removed, which is what `verify-deleted` does: it reports all three key families and exits 1. Reproduce it in about a minute with [`bench/real/repro_delete_thread_10k.py`](../bench/real/repro_delete_thread_10k.py) (measured on Redis 8.12.0, 2026-12-10).

## Growth and retention

| MAQS item | memxray check | what the result shows | limits |
|---|---|---|---|
| C1 (retention policy per store) | `MX-H001` no expiry; `MX-H002` stale; size per table or key family | Stores where records never expire, and how much is older than `--stale-days`. | State only: shows that nothing expires, not what the policy is. |
| C1 (overflow behaviour) | `MX-H005` no `maxmemory`; `MX-H006` eviction policy | Redis instances with no memory limit, or an eviction policy that can silently drop memories. | Redis only. |
| C5 (caches have TTL) | `MX-H001` per Redis key family | Key families with no TTL. | |
| 0.6 (baseline volumes) | the scan report; `--write-baseline FILE` | Records and bytes per table or key family, saved for comparison. | Storage volumes only; not context size or retrieval time. |

## Write integrity and content

| MAQS item | memxray check | what the result shows | limits |
|---|---|---|---|
| B1 (no duplicate writes) | `MX-H003` duplicate | The same text stored more than once for the same owner. | |
| B3 (dedup by meaning, not source) | `MX-H009` near-duplicate | The same fact stored again in other words. | Pattern-based; negations are kept apart, other paraphrases may be missed. |
| A2 (secrets kept out of memory) | `MX-T009` secret | API keys, tokens, private keys and database URLs with passwords in stored values; masked in the report. | Known formats only; names and other personal data are not detected. |
| A3 (service content kept out of user memory) | `MX-H004` not a user fact | Tool output, job receipts, the assistant talking about itself, pasted tables, stored as user memory. | Heuristic. |

## Not covered

- Content-addressed residue: copies of deleted text that do not carry the id.
- Vector index internals. Measured on Redis 8.12.0 with our own test data ([`bench/real/redis_vector_delete_probe.py`](../bench/real/redis_vector_delete_probe.py)): a deleted document is never returned by a vector search, but part of its vectors stay in the index as `marked_deleted` for a while (904 of 5,000 were still there after 10 idle minutes). That is residue in memory, not retrievable content. memxray does not report it yet.
- Stores that implement deletion as a soft delete in a vector index, where the deleted node keeps taking part in other queries' results: a different case, not measured here.
