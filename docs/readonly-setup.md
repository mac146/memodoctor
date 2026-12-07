# Run memxray with a read-only account

memxray only reads. You don't have to take that on trust: give it an account that **cannot** write, and the database itself enforces it. This page shows how, for Redis and Postgres.

Use a separate account for memxray, not your app's account. Then a security reviewer only has to check the account, not the tool.

## Redis (6.0 or later, ACL)

Create a user that can run only the commands memxray sends:

```
ACL SETUSER memxray on >CHOOSE-A-LONG-PASSWORD ~* resetchannels -@all +ping +select +info +config|get +scan +type +pttl +memory|usage +object|idletime +get +getrange +hscan +lrange +srandmember +zrange +xrange +json.get +client|no-touch
```

Then scan with it:

```bash
memxray scan "redis://memxray:CHOOSE-A-LONG-PASSWORD@your-redis:6379/0"
```

What the rules mean:

- `-@all` starts from nothing; each `+command` adds one read command back.
- `~*` lets it read every key. To scan only agent memory, narrow it, for example `~checkpoint* ~store* ~mem0*`, and pass the same pattern to `--match`.
- `+config|get` allows only `CONFIG GET` (used to read `maxmemory` and the eviction policy), not `CONFIG SET`. You can leave it out: memxray then skips the eviction check and says so.
- `+json.get` is needed only if you use RedisJSON (LangGraph's Redis checkpointer does).
- `+object|idletime` is optional. Without it, staleness uses `created_at` fields only.
- `+client|no-touch` lets memxray turn on `CLIENT NO-TOUCH` (Redis 7.2+) for its own connection, so reading values does not update the keys' last-access time (LRU/LFU), which Redis uses to pick keys to evict. It changes nothing for other clients. Without it (or on Redis older than 7.2) the scan still works, but the keys it read look freshly used afterwards; the report says so. See [SECURITY.md](../SECURITY.md).

Check the user can't write:

```
redis-cli --user memxray --pass CHOOSE-A-LONG-PASSWORD SET probe 1
(error) NOPERM User memxray has no permissions to run the 'set' command
```

**Managed Redis** (ElastiCache, Redis Cloud, Upstash, Azure): most support ACL users or read-only roles in their console. If yours doesn't, scan a replica, or a copy restored from a backup, instead of the primary.

## Postgres (14 or later)

Create a login role that can read and nothing else:

```sql
CREATE ROLE memxray LOGIN PASSWORD 'choose-a-long-password';
ALTER ROLE memxray SET default_transaction_read_only = on;
GRANT CONNECT ON DATABASE yourdb TO memxray;
GRANT pg_read_all_data TO memxray;
```

Then scan with it:

```bash
memxray scan "postgresql://memxray:choose-a-long-password@your-host:5432/yourdb"
```

Notes:

- `pg_read_all_data` (Postgres 14+) gives `SELECT` on every table. To limit it to agent memory, skip that line and grant only the tables you want, for example:
  ```sql
  GRANT USAGE ON SCHEMA public TO memxray;
  GRANT SELECT ON public.checkpoints, public.checkpoint_blobs, public.checkpoint_writes, public.store TO memxray;
  ```
  memxray scans only the tables it can read.
- memxray also opens its own session as read-only, so with this role writes are blocked twice: by the role's grants and by the read-only session.
- It sets `statement_timeout = 60s` for its own session, and every query it sends has a `LIMIT`, so a slow query can't hold locks for long. A check that hits the timeout is skipped with a note; the rest of the scan goes on.
- It lists only tables the role can `SELECT` from (`has_table_privilege`), so a role limited to a few tables scans just those.

Check the role can't write:

```sql
-- connected as memxray
CREATE TABLE probe (x int);
ERROR:  cannot execute CREATE TABLE in a read-only transaction
```

## Even safer: scan a copy

If production credentials are off limits, restore last night's backup (a Redis `dump.rdb` or a Postgres dump) into a throwaway database and point memxray at that. Findings about growth, expiry, duplicates and memory content are the same on a recent copy.

## What memxray sends over the network

Only queries to the database you point it at, plus, if you use `--judge`, requests to the Ollama server you choose (default `localhost`). No telemetry, no usage data, no calls home. See [SECURITY.md](../SECURITY.md).
