# Security

## Reporting a vulnerability

Please **don't open a public issue** for a security problem in memdoctor itself (for example a way to make it write to the scanned store, leak an unmasked secret, or send memory text somewhere it shouldn't).

Report it privately through GitHub: **Security → Report a vulnerability** on this repository. We aim to reply within 7 days.

## What memdoctor promises

- **Read-only.** Redis: only read commands (`SCAN`, `TYPE`, `GET`, `GETRANGE`, `JSON.GET`, `HSCAN`, `LRANGE`, `ZRANGE`, `XRANGE`, `MEMORY USAGE`, `PTTL`, `OBJECT IDLETIME`, `INFO`, `CONFIG GET`). Postgres: the session is opened with `read_only = True`, so the server itself rejects writes.
- **Secrets masked** in the terminal report and in `--json` output.
- **No network calls** other than to the database you point it at and, only with `--judge`, the Ollama server you choose (default `localhost`).

A break in any of these is a security bug.

## What memdoctor does not promise

memdoctor finds **some** planted or poisoned memories. It misses many (see the benchmarks in the README). A clean scan does not mean your agent's memory is safe.
