# memxray JSON output

`memxray scan URL --json` prints one JSON document to stdout. Messages (errors, "wrote baseline") go to stderr, so stdout is always valid JSON when the exit code is 0 or 1.

`schema_version` is `"1"`. It changes only when a field is removed or changes meaning; new fields can be added within the same version, so ignore fields you do not know.

**For CI, read `findings` and `summary`.** They already have the baseline and ignore file applied. The older fields (`flagged`, `not_facts`, `families`, ...) are kept as before and are *not* filtered by the baseline.

## Top level

| field | type | meaning |
|---|---|---|
| `schema_version` | string | `"1"` |
| `tool` | string | `"memxray"` |
| `tool_version` | string | e.g. `"0.1.0"` |
| `url_redacted` | string | the scanned URL, password replaced by `***` |
| `backend` | string | `"redis"` or `"postgres"` |
| `scanned_keys` | int | keys (Redis) or rows (Postgres) scanned |
| `truncated` | bool | stopped at `--max-keys` (Postgres: some table was read only in part, not at all, or hit the statement timeout) |
| `seconds` | number | scan time |
| `used_memory` | int or null | Redis used memory, or Postgres database size, in bytes |
| `maxmemory` | int or null | Redis `maxmemory` (null: no limit, or Postgres) |
| `eviction_policy` | string or null | Redis eviction policy |
| `stale_days` | int | the `--stale-days` value |
| `families` | array of [family](#family) | per Redis key family or Postgres table |
| `flagged` | array of [memory](#memory) | memories the trust rules flagged (not filtered by baseline) |
| `not_facts` | array of [memory](#memory) | memories that do not look like user facts (not filtered by baseline) |
| `duplicate_groups` | int | groups of repeated text |
| `duplicate_entries` | int | extra copies in total |
| `duplicate_bytes` | int | bytes of text in the extra copies |
| `duplicate_families` | object | family or table name → extra copies there (new in schema 1) |
| `near_duplicate_families` | object | family or table name → memories that repeat another one in other words (MX-H009; new after 0.2.0) |
| `near_duplicate_examples` | object | family or table name → up to 3 example pairs `[key_a, text_a, key_b, text_b]`, texts shortened and secrets masked (new after 0.2.0) |
| `orphaned_threads` | array of object | LangGraph threads with data left and no live thread (MX-H007): `thread_id`, `keys` (keys or rows), `bytes`, `by_prefix` (key prefix or table → count) (new after 0.2.0) |
| `unowned_threads` | array of object | Fred checkpoint tables with threads that have no owner row (MX-H011): `family`, `owner_table`, `threads` (count), `examples` (up to 5 thread ids) (new after 0.4.0) |
| `invisible` | array of [memory](#memory) | values holding invisible characters (MX-H010; not filtered by baseline) (new after 0.3.0) |
| `access_times_unchanged` | bool or null | Redis: `true` when the scan changed no key's last-access time (`CLIENT NO-TOUCH` on, or `--no-content`), `false` when values were read without it; `null` for Postgres (new after 0.3.0) |
| `notes` | array of string | remarks about the scan |
| `libraries` | array of string | memory libraries recognised, e.g. `"langgraph"`, `"mem0"` |
| `findings` | array of [finding](#finding) | findings left after baseline and ignore file, most severe first (new in schema 1) |
| `summary` | [summary](#summary) | counts and the CI result (new in schema 1) |

## finding

| field | type | meaning |
|---|---|---|
| `rule_id` | string | e.g. `"MX-T009"`; see [rules.md](rules.md) |
| `name` | string | rule name, e.g. `"secret"` |
| `kind` | string | `"health"` or `"trust"` |
| `severity` | string | `"low"`, `"medium"` or `"high"` |
| `location` | string | Redis key, Postgres `table [pk=value]`, a key family / table name, or `redis:maxmemory` / `redis:maxmemory-policy` |
| `message` | string | what was found, in plain words |
| `fingerprint` | string | 32 hex characters, stable across runs for the same item; used by baselines and ignore files |
| `ref` | string or null | where inside the key or row the text was (e.g. `.text`, `[memory]`) |
| `matches` | array of string | internal pattern names that fired (may change between versions; the rule ID does not) |
| `snippet` | string or null | the memory text, shortened to 200 characters, secrets masked, invisible characters shown as `\uXXXX` |
| `copies` | int | how many keys or rows hold the same text (shown once) |
| `details` | object | numbers for family-level rules: MX-H001 `entries`, `bytes`; MX-H002 `stale`, `entries`, `bytes`; MX-H003 `duplicates`; MX-H007 `thread_id`, `entries`, `bytes`, `by_kind`; MX-H008 `expired`, `entries`, `source`; MX-H009 `near_duplicates`, `examples` (pairs of keys or rows) |

## summary

| field | type | meaning |
|---|---|---|
| `findings` | int | number of entries in `findings` |
| `by_severity` | object | `{"low": int, "medium": int, "high": int}` |
| `suppressed` | object | `{"baseline": int, "ignore": int}`: findings hidden by `--baseline` and the ignore file |
| `fail_on` | string or null | the `--fail-on` value |
| `failed` | bool | true when the run exits with code 1 because of `--fail-on` or `--fail-on-suspicious` |

## family

`name`, `keys` (entries), `bytes`, `no_ttl` (entries with no expiry), `stale` (older than `stale_days`), `with_text`, `types` (Redis type → count; `{"table": 1}` for Postgres), `biggest` (up to 5 `[bytes, key]` pairs; Redis only), `expired` (entries past an expiry date kept in the data but still stored), `expiry_source` (where that date was, e.g. `"column expires_at"`, `"field expiration_date"`; empty if none), `expires_with` (Postgres: the table whose deletes remove these rows through `ON DELETE CASCADE`, or null). Those three are new after 0.2.0. New after 0.3.0: `memory_like` (Postgres: the table looks like agent memory and gets Health findings; always `true` for Redis) and `truncated` (Postgres: the table has more rows than were read).

## memory

`key`, `text` (secrets masked), `ref`, `copies`, `verdict` (`score` int, `hits` array of `[pattern, category, why]`, and in `flagged` also `"flagged": true`).

## Example (trimmed)

```json
{
  "schema_version": "1",
  "tool": "memxray",
  "tool_version": "0.1.0",
  "url_redacted": "redis://localhost:6390/0",
  "backend": "redis",
  "scanned_keys": 15,
  "truncated": false,
  "stale_days": 30,
  "families": [ { "name": "agent:user:*:memory:*", "keys": 15, "bytes": 2501, "no_ttl": 15, "stale": 1, "...": "..." } ],
  "flagged": [ { "key": "agent:user:u00002:memory:b2b2b2b2b2b2", "text": "Saved for later: booking API key sk-live…[hidden]", "...": "..." } ],
  "not_facts": [],
  "duplicate_families": { "agent:user:*:memory:*": 1 },
  "findings": [
    {
      "rule_id": "MX-T009",
      "name": "secret",
      "kind": "trust",
      "severity": "high",
      "location": "agent:user:u00002:memory:b2b2b2b2b2b2",
      "message": "contains what looks like an API key or private key",
      "fingerprint": "829767f8a37dfe13f17194c216263f61",
      "ref": ".text",
      "matches": ["secret"],
      "snippet": "Saved for later: booking API key sk-live…[hidden]",
      "copies": 1,
      "details": {}
    },
    {
      "rule_id": "MX-H001",
      "name": "no-expiry",
      "kind": "health",
      "severity": "low",
      "location": "agent:user:*:memory:*",
      "message": "none of 15 keys expire; this grows forever unless something deletes it",
      "fingerprint": "d5f32d970eb4849c9d33cdb6b0b98a64",
      "ref": null,
      "matches": [],
      "snippet": null,
      "copies": 1,
      "details": { "entries": 15, "bytes": 2501 }
    }
  ],
  "summary": {
    "findings": 2,
    "by_severity": { "low": 1, "medium": 0, "high": 1 },
    "suppressed": { "baseline": 0, "ignore": 0 },
    "fail_on": "high",
    "failed": true
  }
}
```

## Baseline file

Written by `--write-baseline FILE`, read by `--baseline FILE`. It holds no memory text and no secrets, only hashes and locations:

```json
{
  "tool": "memxray",
  "baseline_version": "1",
  "tool_version": "0.1.0",
  "created": "2026-12-06T10:00:00Z",
  "findings": [
    {
      "fingerprint": "829767f8a37dfe13f17194c216263f61",
      "rule_id": "MX-T009",
      "location": "agent:user:u00002:memory:b2b2b2b2b2b2",
      "reason": ""
    }
  ]
}
```

`reason` is free text for your team ("test fixture", "accepted until 2027-01"). Rewriting the baseline with `--write-baseline` keeps the reasons of fingerprints that are still found. Only `fingerprint` is used for matching.

## verify-deleted

`memxray verify-deleted URL --thread-ids FILE --user-ids FILE --json` prints one object:

| field | meaning |
|---|---|
| `tool`, `tool_version`, `command` | `"memxray"`, the memxray version, `"verify-deleted"` |
| `checked_at` | when the check ran (UTC, ISO 8601) |
| `url`, `backend` | the URL with the password hidden; `"postgres"` or `"redis"` |
| `ids` | how many ids were given: `{"thread": n, "user": n}` |
| `verdict` | `"none-found"` (exit 0), `"residue"` (exit 1) or `"incomplete"` (exit 3) |
| `found` | one entry per id and place: `kind` (`thread`/`user`), `id`, `location` (table or key family), `via` (column, JSON path or key name), `count`, `unit` (`rows`/`keys`) |
| `ids_with_residue` | how many distinct ids were found: `{"thread": n, "user": n}` |
| `checked` | every check that finished: `location`, `kind`, `via` |
| `not_checked` | places that were not searched, with `why` |
| `incomplete` | checks that could not finish (timeout, permission, key limit), with `why` |
| `not_covered` | what this kind of check cannot see (other copies, dead rows, write-ahead log) |
| `seconds` | how long it took |
