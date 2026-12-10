# Real-library scripts

Scripts that write agent memory with the **real libraries** (not hand-made
keys), so memxray can be checked against what LangGraph and Mem0 actually
store. They were used to find and confirm the checks in memxray 0.3.0 and
the fixes after it. None of them needs an API key unless noted.

Versions used (2026-12-07): `langgraph` 1.2.25, `langgraph-checkpoint` 4.3.2,
`langgraph-checkpoint-redis` 0.6.0, `langgraph-checkpoint-postgres` 3.2.1,
`mem0ai` 2.2.1, Redis 8.12 (`redis:8`), Postgres 17 + pgvector
(`pgvector/pgvector:pg17`).

```bash
pip install langgraph==1.2.25 langgraph-checkpoint-postgres==3.2.1 langgraph-checkpoint-redis==0.6.0
pip install mem0ai==2.2.1           # only for the Mem0 scripts
docker run -d --name mx-redis -p 6390:6379 redis:8
docker run -d --name mx-pg -e POSTGRES_PASSWORD=pw -p 5434:5432 pgvector/pgvector:pg17
```

Use throwaway databases: several scripts flush or write a lot of data.
`langgraph-checkpoint-redis` needs Redis **database 0** (RediSearch indexes only work there).

| script | what it writes | what memxray should report |
|---|---|---|
| `seed_langgraph_redis.py URL` | RedisSaver graph with a subgraph, a thread id with colons, a ShallowRedisSaver thread; then removes one thread's `checkpoint_latest` pointers | `MX-H007` for thread `half-deleted` only; no Trust findings |
| `seed_langgraph_pg.py URL` | PostgresSaver runs (one with `api_key` in the config), PostgresStore with a 3 s TTL and no sweeper plus a vector index; deletes one thread's `checkpoints` rows | `MX-T009` at `checkpoints [...] .metadata.api_key`, `MX-H007` for `to-be-orphaned`, `MX-H008` and `MX-H009` on `store`, `store_vectors` shown `via store` |
| `seed_mem0_pg.py URL` | Mem0 pgvector memories (`infer=False`, fake embedder): near-duplicates, a negated memory, expired memories, an API key, a folder path with a zero-width space | on `mem0`: `MX-H008` low, `MX-H009` (1), `MX-H010` (1), `MX-T009` (1) |
| `repro_delete_thread_10k.py URL [--async]` | one thread with 10,050 checkpoints, then `delete_thread()` (about 1 minute) | `before: {... 10050 ...}` / `after: {'checkpoint': 50, 'checkpoint_write': 50, 'write_keys_zset': 50}`; memxray then reports `MX-H007`, 150 keys left for `ops-agent:long-session` ([langgraph-redis#280](https://github.com/redis-developer/langgraph-redis/issues/280)) |
| `redis_vector_delete_probe.py URL --yes-flush` | 20,000 hashes in an HNSW index (`FT.CREATE ... VECTOR HNSW`), `DEL` 5,000 of them, then 1,000 KNN queries (half of them the exact deleted vectors) against that index, a fresh index of the survivors and a second fresh index as a control; then waits up to 10 minutes for cleanup (about 12 minutes) | Redis 8.12.0: no deleted document is ever returned; `FT.INFO` shows part of the deleted vectors still in the graph as `marked_deleted` (1,928 right after, 904 still there after 10 idle minutes; varies run to run); recall against the exact answer is about the same with and without them (0.54 vs 0.55, control 0.56), so any effect on other results is within normal HNSW variation in this test |
| `redis_touch_probe.py URL --yes-flush` | tries each command memxray sends, with and without `CLIENT NO-TOUCH`, and prints whether it reset the key's idle time | without NO-TOUCH: `RESET` for GETRANGE, GET, HSCAN, LRANGE, ZRANGE, SRANDMEMBER, XRANGE, JSON.GET; `kept` for TYPE, PTTL, MEMORY USAGE, OBJECT IDLETIME, EXISTS, SCAN. With NO-TOUCH: `kept` for all |
| `lg_workload.py redis\|postgres URL [--no-embed]` | a realistic agent: tool calls, a subagent subgraph, `interrupt()` approvals, long-term memories in the store, updates and deletes, `delete_thread()` on half the threads | depends on options; `--no-embed` avoids Ollama |
| `lg_long_session.py redis\|postgres URL TURNS` | one long session with trimmed history, then `delete_thread()` | nothing left over for short sessions; over 10,000 checkpoints on Redis see the repro above |
| `lg_redis_ttl_refresh.py URL` | RedisSaver with a 15 s TTL and `refresh_on_read` | prints key counts as the TTL refreshes and then expires |
| `mem0_workload.py pgvector\|redis URL HISTORY_DB` | Mem0 with an LLM extracting memories from chats (tool output, receipts, a zero-width path, an API key) | `MX-H004`, `MX-T009`, `MX-H010`, duplicates. **Needs Ollama** (`qwen2.5:3b`, `nomic-embed-text`); Mem0 on Redis also needs `redisvl` 0.27.2 or older |

Then scan:

```bash
memxray scan redis://localhost:6390/0
memxray scan postgresql://postgres:pw@localhost:5434/lg
```

The integration tests run the first three seeders when the libraries are
installed (`tests/integration/test_real_libraries.py`); see `tests/integration/conftest.py`
for the environment variables.
