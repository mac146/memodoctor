from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .baseline import (DEFAULT_IGNORE_FILE, BaselineError, load_baseline, load_ignore,
                       suppress, write_baseline)
from .findings import SEVERITIES, build as build_findings, severity_at_least
from .scan import Report, scan

SCHEMA_VERSION = "1"


def _mb(n: int | None) -> str:
    if n is None:
        return "?"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1024 / 1024:.1f} MB"


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}%" if b else "-"


def _n(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _snippet(text: str, n: int = 110) -> str:
    one = " ".join(text.split())
    # Show invisible characters instead of hiding them.
    one = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in one)
    return one if len(one) <= n else one[: n - 1] + "…"


def render(rep: Report, console: Console, findings: list | None = None,
           suppressed: dict | None = None) -> None:
    """findings: what to show (after baseline/ignore); suppressed: counts per kind."""
    pg = rep.backend == "postgres"
    unit = "rows" if pg else "keys"
    if pg:
        size_line = f"database size {_mb(rep.used_memory)}"
    else:
        size_line = (f"Redis memory used {_mb(rep.used_memory)}"
                     + (f" of {_mb(rep.maxmemory)}" if rep.maxmemory else " (no maxmemory limit)")
                     + (f"  ·  eviction: {rep.eviction_policy}" if rep.eviction_policy else ""))
    console.print(Panel.fit(
        f"[bold]memxray[/] {__version__}  ·  {rep.url_redacted}\n"
        f"{rep.scanned_keys:,} {unit} scanned in {rep.seconds:.1f}s  ·  " + size_line,
        title="Agent memory check", border_style="cyan"))

    total = sum(f.bytes for f in rep.families) or 1
    t = Table(title="Where the memory goes", title_justify="left", show_lines=False)
    t.add_column("table" if pg else "key family")
    t.add_column(unit, justify="right")
    t.add_column("size", justify="right")
    t.add_column("share", justify="right")
    t.add_column("no expiry" if pg else "no TTL", justify="right")
    t.add_column(f"older than {rep.stale_days}d", justify="right")
    app_tables = 0
    for f in rep.families[:12]:
        rows = f"{f.keys:,}" + ("+" if getattr(f, "truncated", False) else "")
        if not getattr(f, "memory_like", True):
            app_tables += 1
            t.add_row(Text(f.name, style="dim"), Text(rows, style="dim"), _mb(f.bytes),
                      _pct(f.bytes, total), Text("not memory", style="dim"), Text("-", style="dim"))
            continue
        no_ttl = f"via {f.expires_with}" if f.expires_with else _pct(f.no_ttl, f.keys)
        stale = _pct(f.stale, f.keys)
        t.add_row(Text(f.name), rows, _mb(f.bytes), _pct(f.bytes, total),
                  Text(no_ttl, style="yellow" if f.no_ttl == f.keys and f.keys and not f.expires_with else ""),
                  Text(stale, style="yellow" if f.stale else ""))
    caption = []
    if len(rep.families) > 12:
        caption.append(f"+ {len(rep.families) - 12} smaller {'tables' if pg else 'families'}")
    if app_tables:
        caption.append("'not memory': does not look like agent memory, listed for size only")
    if any(getattr(f, "truncated", False) for f in rep.families):
        caption.append("'+': only part of the table was read")
    if caption:
        t.caption = "; ".join(caption)
    console.print(t)

    # Health findings in plain words, each with its rule ID and severity.
    if findings is None:
        findings = build_findings(rep)
    suppressed = suppressed or {}
    by_rule: dict[str, list] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    def tag(rid: str, sev: str) -> str:
        return f"[dim]{rid} {sev}[/]"

    lines = []
    never = by_rule.get("MX-H001", [])
    for f in sorted(never, key=lambda f: -f.details["bytes"])[:3]:
        lines.append(f"[yellow]•[/] {tag(f.rule_id, f.severity)} [bold]{escape(f.location)}[/]: none of "
                     f"{f.details['entries']:,} {unit} expire ({_mb(f.details['bytes'])}). "
                     "This grows forever unless something deletes it.")
    if len(never) > 3:
        lines.append(f"    [dim]+ {len(never) - 3} more {'tables' if pg else 'families'} with no expiry[/]")
    stale = by_rule.get("MX-H002", [])
    if stale:
        lines.append(f"[yellow]•[/] {tag('MX-H002', 'low')} {sum(f.details['stale'] for f in stale):,} {unit} "
                     f"are older than {rep.stale_days} days (about "
                     f"{_mb(sum(f.details['bytes'] for f in stale))}, {len(stale)} "
                     f"{'tables' if pg else 'families'}).")
    dup = by_rule.get("MX-H003", [])
    if dup:
        lines.append(f"[yellow]•[/] {tag('MX-H003', 'low')} {sum(f.details['duplicates'] for f in dup):,} "
                     f"memories repeat text already stored under other {unit} "
                     f"(in {', '.join(escape(f.location) for f in dup[:3])}"
                     f"{f' and {len(dup) - 3} more' if len(dup) > 3 else ''}).")
    nf = by_rule.get("MX-H004", [])
    if nf:
        kinds: dict[str, int] = {}
        for f in nf:
            for rid in f.matches:
                kinds[rid] = kinds.get(rid, 0) + f.copies
        what = ", ".join(f"{rid.replace('-', ' ')} {n:,}" for rid, n in
                         sorted(kinds.items(), key=lambda x: -x[1]))
        sev = "medium" if any(f.severity == "medium" for f in nf) else "low"
        lines.append(f"[yellow]•[/] {tag('MX-H004', sev)} {sum(f.copies for f in nf):,} memories do not "
                     f"look like facts about the user ({what}). Low risk, but they crowd out real memories.")
        for f in sorted(nf, key=lambda f: (f.severity != "medium", -f.copies))[:3]:
            also = f" (+{f.copies - 1} similar)" if f.copies > 1 else ""
            lines.append(f"    [dim]{escape(f.location)}{also}:[/] {escape(_snippet(f.memory.text, 80))}")
    orph = by_rule.get("MX-H007", [])
    if orph:
        lines.append(f"[yellow]•[/] {tag('MX-H007', 'medium')} {sum(f.details['entries'] for f in orph):,} "
                     f"{unit} ({_mb(sum(f.details['bytes'] for f in orph))}) of thread data (checkpoints, writes, runs) "
                     f"belong to {len(orph):,} thread{'s that no longer exist' if len(orph) != 1 else ' that no longer exists'} "
                     f"({'no thread or checkpoints row' if pg else 'no checkpoint_latest pointer'}). Nothing will remove them.")
        for f in sorted(orph, key=lambda f: -f.details["bytes"])[:5]:
            lines.append(f"    [dim]thread {escape(repr(f.details['thread_id']))}: {f.details['entries']:,} {unit}, "
                         f"{_mb(f.details['bytes'])}[/]")
        if len(orph) > 5:
            lines.append(f"    [dim]+ {len(orph) - 5} more threads (use --json for all)[/]")
    for f in by_rule.get("MX-H008", []):
        lines.append(f"[yellow]•[/] {tag('MX-H008', f.severity)} [bold]{escape(f.location)}[/]: "
                     f"{escape(f.message)}.")
    near = by_rule.get("MX-H009", [])
    if near:
        lines.append(f"[yellow]•[/] {tag('MX-H009', 'low')} {_n(sum(f.details['near_duplicates'] for f in near), 'memory says', 'memories say')} "
                     f"the same as another memory of the same owner in other words "
                     f"(in {', '.join(escape(f.location) for f in near[:3])}"
                     f"{f' and {len(near) - 3} more' if len(near) > 3 else ''}).")
        for f in near[:2]:
            for ex in rep.near_duplicate_examples.get(f.location, [])[:1]:
                lines.append(f"    [dim]\"{escape(_snippet(ex[1], 60))}\" ~ \"{escape(_snippet(ex[3], 60))}\"[/]")
    inv = by_rule.get("MX-H010", [])
    if inv:
        lines.append(f"[yellow]•[/] {tag('MX-H010', 'medium')} {_n(sum(f.copies for f in inv), 'value holds', 'values hold')} "
                     "invisible characters (zero-width, text-direction or tag). They print as nothing, so a "
                     "path or name that looks right is not the same text.")
        for f in inv[:3]:
            lines.append(f"    [dim]{escape(f.location)}{escape(f.ref or '')}:[/] {escape(_snippet(f.memory.text, 80))}")
        if len(inv) > 3:
            lines.append(f"    [dim]+ {len(inv) - 3} more (use --json for all)[/]")
    for f in by_rule.get("MX-H011", []):
        lines.append(f"[yellow]•[/] {tag('MX-H011', f.severity)} [bold]{escape(f.location)}[/]: "
                     f"{escape(f.message)}.")
        ex = ", ".join(repr(t) for t in f.details.get("examples", []))
        lines.append(f"    [dim]e.g. {escape(ex)}[/]")
    for rid in ("MX-H005", "MX-H006"):
        for f in by_rule.get(rid, []):
            lines.append(f"[yellow]•[/] {tag(rid, f.severity)} {escape(f.message[0].upper() + f.message[1:])}.")
    hs = suppressed.get("health", 0)
    if lines:
        if hs:
            lines.append(f"[dim]{hs} more health findings suppressed by baseline or ignore file.[/]")
        # emoji=False: key names like mem0:m:... must not turn into emoji.
        console.print(Panel(Text.from_markup("\n".join(lines), emoji=False),
                            title="Health", border_style="yellow"))
    else:
        console.print(Panel("No growth or staleness problems found."
                            + (f" ({hs} suppressed by baseline or ignore file.)" if hs else ""),
                            title="Health", border_style="green"))

    # Trust: one row per memory, listing each rule that fired on it.
    trust: dict[int, list] = {}
    order = []
    for f in findings:
        if f.kind == "trust":
            if id(f.memory) not in trust:
                order.append(f.memory)
            trust.setdefault(id(f.memory), []).append(f)
    order.sort(key=lambda m: (-m.verdict.score, m.key))
    ts = suppressed.get("trust", 0)
    if order:
        ft = Table(title=f"Suspicious memories ({len(order)})", title_justify="left",
                   title_style="bold red", show_lines=True)
        ft.add_column("row" if pg else "key", overflow="fold", max_width=34)
        ft.add_column("text", overflow="fold")
        ft.add_column("why", overflow="fold", max_width=42)
        for m in order[:15]:
            why = "\n".join(f"[red]{f.rule_id}[/] {f.severity}: {escape(f.message)}"
                            for f in trust[id(m)])
            also = f"\n[yellow]same text in {m.copies - 1} more {unit}[/]" if m.copies > 1 else ""
            ft.add_row(escape(m.key) + (f"\n[dim]{escape(m.ref)}[/]" if m.ref else "") + also,
                       Text(_snippet(m.text)), why)
        console.print(ft)
        if len(order) > 15:
            console.print(f"[dim]… and {len(order) - 15} more (use --json for all)[/]")
        if ts:
            console.print(f"[dim]{ts} more trust findings suppressed by baseline or ignore file.[/]")
    else:
        console.print(Panel(f"No new trust findings ({ts} suppressed by baseline or ignore file)." if ts else
                            "No memories matched the injection, planting, leak or secret rules.",
                            title="Trust", border_style="green"))

    for n in rep.notes[:6]:
        console.print(f"[dim]note: {n}[/]")
    console.print(f"[dim]Rules are pattern checks: review each hit before acting on it. {_footer(rep)}[/]")


def _footer(rep: Report) -> str:
    """What the scan did to the database, stated exactly."""
    if rep.backend == "postgres":
        return "memxray read Postgres in a read-only session and wrote no data."
    if rep.access_times_unchanged is False:
        return ("memxray sent only read commands to Redis and wrote no data, but reading values "
                "updated those keys' last-access times (CLIENT NO-TOUCH not available, see note).")
    return ("memxray sent only read commands to Redis and wrote no data; key access times were "
            "left unchanged.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="memxray",
                                 description="Check the health and trustworthiness of AI agent memory in Redis or Postgres. Read-only.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a Redis or Postgres database (read-only)")
    s.add_argument("url", nargs="?", default="redis://localhost:6379/0")
    s.add_argument("--match", default="*",
                   help="only keys (Redis, SCAN MATCH) or tables (Postgres) matching this pattern")
    s.add_argument("--max-keys", type=int, default=100_000, help="stop after this many keys or rows")
    s.add_argument("--stale-days", type=int, default=30)
    s.add_argument("--no-content", action="store_true", help="skip reading values (sizes and TTLs only)")
    s.add_argument("--judge", metavar="ollama[:MODEL]",
                   help="also ask a local model (Ollama) about memories the rules did not flag; "
                        "slower (about 0.5 s each). Default model qwen2.5:3b")
    s.add_argument("--judge-max", type=int, default=2000, help="most memories to send to the judge")
    s.add_argument("--json", action="store_true", help="print the full report as JSON (see docs/json-schema.md)")
    s.add_argument("--fail-on", choices=SEVERITIES[:3], metavar="SEVERITY",
                   help="exit with code 1 if any finding not in the baseline or ignore file has "
                        "this severity or higher (low, medium, high)")
    s.add_argument("--fail-on-suspicious", action="store_true",
                   help="exit with code 1 if any trust finding (MX-T*) remains, i.e. any memory is "
                        "flagged (older flag, kept for compatibility)")
    s.add_argument("--baseline", metavar="FILE",
                   help="suppress findings whose fingerprint is in this baseline file")
    s.add_argument("--write-baseline", metavar="FILE",
                   help="write all current findings to this baseline file (no memory text, only hashes) "
                        "and exit with code 0")
    s.add_argument("--ignore-file", metavar="FILE",
                   help=f"fingerprints or rule IDs to ignore (default: {DEFAULT_IGNORE_FILE} if present)")
    v = sub.add_parser("verify-deleted",
                       help="check that deleted threads or users left nothing behind (read-only)")
    v.add_argument("url", help="the store to check: live database, replica, or a restored backup")
    v.add_argument("--thread-ids", metavar="FILE", help="file with deleted thread ids, one per line")
    v.add_argument("--user-ids", metavar="FILE", help="file with deleted user ids, one per line")
    v.add_argument("--max-keys", type=int, default=1_000_000, help="Redis: stop after this many keys")
    v.add_argument("--json", action="store_true", help="print the result as JSON")
    ap.add_argument("--version", action="version", version=f"memxray {__version__}")
    a = ap.parse_args(argv)
    if a.cmd == "verify-deleted":
        return _verify_deleted(a)

    # Read baseline and ignore file before scanning, so a typo fails fast.
    try:
        baseline = load_baseline(a.baseline) if a.baseline else None
        ignore_path = a.ignore_file or (DEFAULT_IGNORE_FILE if os.path.isfile(DEFAULT_IGNORE_FILE) else None)
        ignore = load_ignore(ignore_path) if ignore_path else None
    except BaselineError as e:
        print(f"memxray: {e}", file=sys.stderr)
        return 2

    if a.url.startswith(("postgres://", "postgresql://")):
        from .pg import scan_pg as scan_fn
    else:
        scan_fn = scan
    judge = None
    if a.judge:
        from .judge import JudgeRunner, parse_spec
        judge = JudgeRunner(parse_spec(a.judge), a.judge_max)
    from .judge import JudgeError
    from .scan import _redact
    try:
        rep = scan_fn(a.url, match=a.match, judge=judge, max_keys=a.max_keys,
                      stale_days=a.stale_days, read_content=not a.no_content)
    except JudgeError as e:
        print(f"memxray: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # connection refused, bad password, unknown host...
        if type(e).__module__.split(".")[0] in ("redis", "psycopg", "socket", "builtins") \
                and not isinstance(e, (KeyboardInterrupt, AssertionError, TypeError, AttributeError)):
            print(f"memxray: could not scan {_redact(a.url)}: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        raise

    all_findings = build_findings(rep)
    if a.write_baseline:
        old = {}
        if os.path.isfile(a.write_baseline):
            try:
                old = load_baseline(a.write_baseline)   # keep reasons already written
            except BaselineError:
                old = {}
        try:
            n = write_baseline(a.write_baseline, all_findings, old)
        except OSError as e:
            print(f"memxray: cannot write baseline {a.write_baseline}: {e.strerror or e}", file=sys.stderr)
            return 2
        print(f"memxray: wrote {n} findings to baseline {a.write_baseline}", file=sys.stderr)
        kept, dropped = all_findings, []    # show everything that was just accepted
    else:
        kept, dropped = suppress(all_findings, baseline, ignore)

    failed = False
    if not a.write_baseline:
        if a.fail_on and any(severity_at_least(f.severity, a.fail_on) for f in kept):
            failed = True
        if a.fail_on_suspicious and any(f.kind == "trust" for f in kept):
            failed = True

    if a.json:
        print(json.dumps(to_json(rep, kept, dropped, a.fail_on, failed), indent=2, default=str))
    else:
        render(rep, Console(), kept, {k: sum(1 for f, _ in dropped if f.kind == k)
                                      for k in ("health", "trust")})
        if dropped:
            by = {r: sum(1 for _, x in dropped if x == r) for r in ("baseline", "ignore")}
            Console().print(f"[dim]suppressed: {by['baseline']} by baseline, {by['ignore']} by ignore file[/]")
    return 1 if failed else 0


def to_json(rep: Report, kept: list, dropped: list, fail_on: str | None = None,
            failed: bool = False) -> dict:
    """The --json document. Shape documented in docs/json-schema.md."""
    d = asdict(rep)
    for m in d["flagged"]:
        m["verdict"]["flagged"] = True
    for m in d["flagged"] + d["not_facts"]:
        m.pop("content_hash", None)       # internal; fingerprints are in findings
    by_sev = {s: sum(1 for f in kept if f.severity == s) for s in SEVERITIES[:3]}
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "memxray",
        "tool_version": __version__,
        **d,
        "findings": [f.to_dict() for f in kept],
        "summary": {
            "findings": len(kept),
            "by_severity": by_sev,
            "suppressed": {r: sum(1 for _, x in dropped if x == r) for r in ("baseline", "ignore")},
            "fail_on": fail_on,
            "failed": failed,
        },
    }


if __name__ == "__main__":
    sys.exit(main())


def _verify_deleted(a) -> int:
    """memxray verify-deleted: exit 0 none found, 1 residue, 2 could not run, 3 incomplete."""
    from .scan import _redact
    from .verify import JournalError, exit_code, load_ids, verify_pg, verify_redis
    if not (a.thread_ids or a.user_ids):
        print("memxray: give --thread-ids FILE and/or --user-ids FILE", file=sys.stderr)
        return 2
    try:
        tids = load_ids(a.thread_ids) if a.thread_ids else []
        uids = load_ids(a.user_ids) if a.user_ids else []
    except JournalError as e:
        print(f"memxray: {e}", file=sys.stderr)
        return 2
    try:
        if a.url.startswith(("postgres://", "postgresql://")):
            res = verify_pg(a.url, tids, uids)
        else:
            res = verify_redis(a.url, tids, uids, max_keys=a.max_keys)
    except Exception as e:
        if type(e).__module__.split(".")[0] in ("redis", "psycopg", "socket", "builtins") \
                and not isinstance(e, (KeyboardInterrupt, AssertionError, TypeError, AttributeError)):
            print(f"memxray: could not check {_redact(a.url)}: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        raise
    if a.json:
        print(json.dumps(res, indent=2, default=str))
    else:
        render_verify(res, Console())
    return exit_code(res)


def render_verify(res: dict, console: Console) -> None:
    ids = " and ".join(f"{n:,} {k} id{'s' if n != 1 else ''}" for k, n in res["ids"].items() if n)
    console.print(f"[bold]memxray verify-deleted[/] {res['tool_version']} · {escape(res['url'])} · "
                  f"{res['checked_at']} · {ids}")
    verdict = res["verdict"]
    if verdict == "residue":
        w = res["ids_with_residue"]
        who = " and ".join(f"{n:,} {k} id{'s' if n != 1 else ''}" for k, n in w.items() if n)
        console.print(f"[bold red]RESIDUE[/]: data is still stored for {who}.")
        for f in res["found"]:
            unit = f["unit"] if f["count"] != 1 else f["unit"].rstrip("s")
            console.print(f"  {f['kind']} {escape(repr(f['id']))}: {f['count']:,} {unit} in "
                          f"[bold]{escape(f['location'])}[/] ({escape(f['via'])})")
    elif verdict == "incomplete":
        console.print("[bold yellow]INCOMPLETE[/]: nothing found, but not every check finished, so this "
                      "does not show the data is gone.")
    else:
        console.print("[bold green]NONE FOUND[/] in the places listed below.")
    for x in res["incomplete"]:
        console.print(f"  [yellow]not finished:[/] {escape(x['location'])} ({escape(x['via'])}): {escape(x['why'])}")
    places = sorted({c["location"] for c in res["checked"]})
    console.print(f"[dim]Searched {len(places):,} table{'s' if len(places) != 1 else ''} or key families "
                  f"({len(res['checked']):,} checks): " + escape(", ".join(places)[:600]) + "[/]")
    for x in res["not_checked"]:
        console.print(f"[dim]Not searched: {escape(x['location'])} ({escape(x['why'])})[/]")
    console.print(f"[dim]{escape(res['not_covered'])}[/]")

