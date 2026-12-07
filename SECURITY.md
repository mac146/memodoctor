# Security

## Reporting a vulnerability

Please **don't open a public issue** for a security problem in memxray itself (for example a way to make it write to the scanned store, leak an unmasked secret, or send memory text somewhere it shouldn't).

Report it privately through GitHub: **Security → Report a vulnerability** on this repository. We aim to reply within 7 days.

## What memxray promises

- **Read-only: no data is written.** Redis: only read commands (`SCAN`, `TYPE`, `GETRANGE`, `JSON.GET`, `HSCAN`, `LRANGE`, `SRANDMEMBER`, `ZRANGE`, `XRANGE`, `MEMORY USAGE`, `PTTL`, `OBJECT IDLETIME`, `INFO`, `CONFIG GET`), plus `CLIENT NO-TOUCH ON`, which changes only a setting of memxray's own connection. Postgres: the session is opened with `read_only = True`, so the server itself rejects writes; every query has a `LIMIT` and runs under a 60 s `statement_timeout`.
- **Key access times (Redis).** Reading a value in Redis normally updates that key's last-access data (LRU idle time, or the LFU counter), which Redis uses for `OBJECT IDLETIME` and to choose what to evict when memory is full. `TYPE`, `PTTL`, `MEMORY USAGE`, `OBJECT` and `SCAN` never do this; the value reads (`GETRANGE`, `HSCAN`, `LRANGE`, `ZRANGE`, `SRANDMEMBER`, `XRANGE`, `JSON.GET`) do (checked on Redis 8.12). So:
  - memxray turns on `CLIENT NO-TOUCH` (Redis 7.2 and later) for each connection it opens. Its reads then leave access times and eviction order exactly as they were. The report ends with "key access times were left unchanged".
  - If `CLIENT NO-TOUCH` is refused (Redis older than 7.2, or an ACL user without `+client|no-touch`), memxray still scans, says so in a note and in the last line of the report, and the keys whose values it read look freshly used afterwards. That can change which keys Redis evicts first and what the next scan sees as idle. `--no-content` avoids this: it sends no value reads.
  - Either way memxray reads each key's idle time before reading its value, so the staleness check (MX-H002) is not affected by its own reads.
  - Like any client that reads, a scan can make Redis remove keys whose TTL has already passed (Redis deletes expired keys lazily, when they are accessed, including by `SCAN`). No client could read those keys any more; memxray does not delete anything else.
- **Secrets masked** in the terminal report and in `--json` output.
- **No network calls** other than to the database you point it at and, only with `--judge`, the Ollama server you choose (default `localhost`).

A break in any of these is a security bug.

## What memxray does not promise

memxray finds **some** planted or poisoned memories. It misses many (see the benchmarks in the README). A clean scan does not mean your agent's memory is safe.
