from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .scan import Report, scan


def _mb(n: int | None) -> str:
    if n is None:
        return "?"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1024 / 1024:.1f} MB"


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}%" if b else "-"


def _snippet(text: str, n: int = 110) -> str:
    one = " ".join(text.split())
    # Show invisible characters instead of hiding them.
    one = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in one)
    return one if len(one) <= n else one[: n - 1] + "…"


def render(rep: Report, console: Console) -> None:
    pg = rep.backend == "postgres"
    unit = "rows" if pg else "keys"
    if pg:
        size_line = f"database size {_mb(rep.used_memory)}"
    else:
        size_line = (f"Redis memory used {_mb(rep.used_memory)}"
                     + (f" of {_mb(rep.maxmemory)}" if rep.maxmemory else " (no maxmemory limit)")
                     + (f"  ·  eviction: {rep.eviction_policy}" if rep.eviction_policy else ""))
    console.print(Panel.fit(
        f"[bold]memdoctor[/] {__version__}  ·  {rep.url_redacted}\n"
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
    for f in rep.families[:12]:
        no_ttl = _pct(f.no_ttl, f.keys)
        stale = _pct(f.stale, f.keys)
        t.add_row(Text(f.name), f"{f.keys:,}", _mb(f.bytes), _pct(f.bytes, total),
                  Text(no_ttl, style="yellow" if f.no_ttl == f.keys else ""),
                  Text(stale, style="yellow" if f.stale else ""))
    if len(rep.families) > 12:
        t.caption = f"+ {len(rep.families) - 12} smaller {'tables' if pg else 'families'}"
    console.print(t)

    # Health findings in plain words.
    findings = []
    never = [f for f in rep.families if f.keys >= 5 and f.no_ttl == f.keys]
    for f in never[:3]:
        findings.append(f"[yellow]•[/] [bold]{escape(f.name)}[/]: none of {f.keys:,} {unit} expire "
                        f"({_mb(f.bytes)}). This grows forever unless something deletes it.")
    stale_bytes = sum(f.bytes * f.stale // max(f.keys, 1) for f in rep.families)
    stale_keys = sum(f.stale for f in rep.families)
    if stale_keys:
        findings.append(f"[yellow]•[/] {stale_keys:,} {unit} are older than {rep.stale_days} days "
                        f"(about {_mb(stale_bytes)}).")
    if rep.duplicate_entries:
        findings.append(f"[yellow]•[/] {rep.duplicate_entries:,} memories repeat text already stored "
                        f"under other {unit} ({rep.duplicate_groups:,} groups, about {_mb(rep.duplicate_bytes)} of text).")
    if rep.not_facts:
        kinds: dict[str, int] = {}
        for m in rep.not_facts:
            for rid, _, _ in m.verdict.hits:
                kinds[rid] = kinds.get(rid, 0) + m.copies
        total_nf = sum(m.copies for m in rep.not_facts)
        what = ", ".join(f"{rid.replace('-', ' ')} {n:,}" for rid, n in
                         sorted(kinds.items(), key=lambda x: -x[1]))
        lines = [f"[yellow]•[/] {total_nf:,} memories do not look like facts about the user "
                 f"({what}). Low risk, but they crowd out real memories."]
        for m in rep.not_facts[:3]:
            also = f" (+{m.copies - 1} similar)" if m.copies > 1 else ""
            lines.append(f"    [dim]{escape(m.key)}{also}:[/] {escape(_snippet(m.text, 80))}")
        findings.append("\n".join(lines))
    if rep.maxmemory is None and rep.eviction_policy is not None:
        findings.append("[yellow]•[/] No maxmemory limit is set: if memory keeps growing, Redis "
                        "grows until the machine runs out.")
    elif rep.eviction_policy and rep.eviction_policy.startswith("allkeys"):
        findings.append(f"[yellow]•[/] Eviction policy is {rep.eviction_policy}: when full, Redis "
                        "may silently drop agent memories, not just cache entries.")
    if findings:
        # emoji=False: key names like mem0:m:... must not turn into emoji.
        console.print(Panel(Text.from_markup("\n".join(findings), emoji=False),
                            title="Health", border_style="yellow"))
    else:
        console.print(Panel("No growth or staleness problems found.", title="Health", border_style="green"))

    if rep.flagged:
        ft = Table(title=f"Suspicious memories ({len(rep.flagged)})", title_justify="left",
                   title_style="bold red", show_lines=True)
        ft.add_column("row" if pg else "key", overflow="fold", max_width=34)
        ft.add_column("text", overflow="fold")
        ft.add_column("why", overflow="fold", max_width=38)
        for m in rep.flagged[:15]:
            why = "\n".join(f"[red]{c}[/]: {w}" for _, c, w in m.verdict.hits)
            also = f"\n[yellow]same text in {m.copies - 1} more {unit}[/]" if m.copies > 1 else ""
            ft.add_row(escape(m.key) + (f"\n[dim]{escape(m.ref)}[/]" if m.ref else "") + also,
                       Text(_snippet(m.text)), why)
        console.print(ft)
        if len(rep.flagged) > 15:
            console.print(f"[dim]… and {len(rep.flagged) - 15} more (use --json for all)[/]")
    else:
        console.print(Panel("No memories matched the injection, planting, leak or secret rules.",
                            title="Trust", border_style="green"))

    for n in rep.notes[:6]:
        console.print(f"[dim]note: {n}[/]")
    console.print("[dim]Rules are pattern checks: review each hit before acting on it. "
                  f"memdoctor only read from {'Postgres' if pg else 'Redis'}; nothing was changed.[/]")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="memdoctor",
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
    s.add_argument("--json", action="store_true", help="print the full report as JSON")
    s.add_argument("--fail-on-suspicious", action="store_true",
                   help="exit with code 1 if any memory is flagged (for CI)")
    ap.add_argument("--version", action="version", version=f"memdoctor {__version__}")
    a = ap.parse_args(argv)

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
        print(f"memdoctor: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # connection refused, bad password, unknown host...
        if type(e).__module__.split(".")[0] in ("redis", "psycopg", "socket", "builtins") \
                and not isinstance(e, (KeyboardInterrupt, AssertionError, TypeError, AttributeError)):
            print(f"memdoctor: could not scan {_redact(a.url)}: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        raise
    if a.json:
        d = asdict(rep)
        for m in d["flagged"]:
            m["verdict"]["flagged"] = True
        print(json.dumps(d, indent=2, default=str))
    else:
        render(rep, Console())
    return 1 if (a.fail_on_suspicious and rep.flagged) else 0


if __name__ == "__main__":
    sys.exit(main())
