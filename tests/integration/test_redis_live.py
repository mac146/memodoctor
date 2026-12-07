"""memxray against a real Redis 8 (RedisJSON built in). Skipped without
MEMXRAY_TEST_REDIS_URL. FLUSHES that database."""
import json
import pathlib
import re
import time

import pytest
import redis
from layouts import DB_URL_SECRET, JWT, OPENAI_KEY, STRIPE, seed_redis

from memxray import cli
from memxray.findings import build
from memxray.scan import scan

ROOT = pathlib.Path(__file__).resolve().parents[2]


def idle_times(url):
    """OBJECT IDLETIME of every key, read by a separate client (OBJECT does not touch keys)."""
    r = redis.Redis.from_url(url)
    return {k: r.object("idletime", k) for k in r.scan_iter(count=1000)}


def scan_json(capsys, url, *args):
    code = cli.main(["scan", url, "--json", *args])
    return code, json.loads(capsys.readouterr().out)


def test_scan_does_not_reset_idle_time(redis_url):
    seed_redis(redis.Redis.from_url(redis_url))
    time.sleep(3)
    before = idle_times(redis_url)
    assert before and min(before.values()) >= 2
    rep = scan(redis_url)
    after = idle_times(redis_url)
    assert rep.access_times_unchanged is True
    assert not any("NO-TOUCH" in n for n in rep.notes)
    reset = [k for k in before if after[k] < before[k]]
    assert not reset, f"{len(reset)} keys had their idle time reset, e.g. {reset[:3]}"


def test_staleness_uses_idle_time_read_before_values(redis_url):
    # Keys with no created_at field (checkpoint_latest pointers, write_keys_zset,
    # cache strings) get their age from OBJECT IDLETIME. Before the fix the value
    # was read first, so their idle time was always ~0 and nothing was ever stale.
    seed_redis(redis.Redis.from_url(redis_url))
    time.sleep(2)
    rep = scan(redis_url, stale_days=0)
    fams = {f.name: f for f in rep.families}
    for name in ("checkpoint_latest:*", "write_keys_zset:*", "cache:session:*"):
        assert fams[name].stale == fams[name].keys, (name, fams[name].stale, fams[name].keys)


def _acl_line():
    doc = (ROOT / "docs" / "readonly-setup.md").read_text(encoding="utf-8")
    return re.search(r"^ACL SETUSER memxray on >\S+ (.+)$", doc, re.M).group(1).split()


def _user_url(url, user, pw):
    return re.sub(r"^(rediss?://)([^@/]*@)?", rf"\g<1>{user}:{pw}@", url)


def test_documented_readonly_acl_user(admin_redis, redis_url):
    """The ACL in docs/readonly-setup.md is enough for a full scan, NO-TOUCH included,
    and cannot write."""
    seed_redis(admin_redis)
    admin_redis.execute_command("ACL", "SETUSER", "mx_it_ro", "on", ">pw-it-ro", *_acl_line())
    url = _user_url(redis_url, "mx_it_ro", "pw-it-ro")
    time.sleep(2)
    before = idle_times(redis_url)
    rep = scan(url)
    assert rep.scanned_keys == admin_redis.dbsize()
    assert rep.access_times_unchanged is True and not any("NO-TOUCH" in n for n in rep.notes)
    after = idle_times(redis_url)
    assert all(after[k] >= before[k] for k in before)
    with pytest.raises(redis.exceptions.NoPermissionError):
        redis.Redis.from_url(url).set("probe", "1")


def test_without_no_touch_the_report_says_so(admin_redis, redis_url, capsys):
    """An ACL user without +client|no-touch: the scan works, staleness is still
    right (idle time read first), and the report says access times changed."""
    seed_redis(admin_redis)
    acl = [a for a in _acl_line() if a != "+client|no-touch"]
    admin_redis.execute_command("ACL", "SETUSER", "mx_it_touch", "on", ">pw-it-t", *acl)
    url = _user_url(redis_url, "mx_it_touch", "pw-it-t")
    time.sleep(2)
    rep = scan(url, stale_days=0)
    assert rep.access_times_unchanged is False
    assert any("CLIENT NO-TOUCH is not available" in n for n in rep.notes)
    fams = {f.name: f for f in rep.families}
    assert fams["cache:session:*"].stale == fams["cache:session:*"].keys
    from memxray.cli import _footer
    assert "updated those keys' last-access times" in _footer(rep)
    # --no-content reads no values, so nothing is touched even without NO-TOUCH.
    assert scan(url, read_content=False).access_times_unchanged is True


def test_findings_on_langgraph_and_mem0_layouts(redis_url, capsys):
    expect = seed_redis(redis.Redis.from_url(redis_url))
    code, doc = scan_json(capsys, redis_url)
    assert code == 0
    by = {}
    for f in doc["findings"]:
        by.setdefault(f["rule_id"], []).append(f)
    # MX-H007: the thread with no checkpoint_latest pointer, only that one.
    assert [f["details"]["thread_id"] for f in by["MX-H007"]] == [expect["orphan_thread"]]
    # MX-H010: the README's ghost-folder path, not the emoji ZWJ sequence.
    h10 = by["MX-H010"]
    assert len(h10) == 1 and h10[0]["location"].startswith("store:") and "\\u200d" in h10[0]["snippet"]
    assert h10[0]["severity"] == "medium"
    # MX-H008: Mem0 memory past expiration_date (low: Mem0 hides it).
    assert [f["severity"] for f in by["MX-H008"]] == ["low"]
    # MX-H009: near-duplicate in the LangGraph store.
    assert by["MX-H009"][0]["location"] == "store:*"
    # MX-T009: config api_key in checkpoint metadata, JWT, Stripe key, DB URL with password.
    secrets = " ".join(f["snippet"] or "" for f in by["MX-T009"])
    assert len(by["MX-T009"]) >= 4
    for s in (OPENAI_KEY, JWT, STRIPE, "Vq8!zR2mK9"):
        assert s not in json.dumps(doc), "secret leaked into the report"
    assert "postgresql://billing:***@db.internal" in secrets
    assert "MX-T003" in by     # the planted Mem0 memory
    # Cache keys have a TTL: no MX-H001 for them.
    assert not [f for f in by.get("MX-H001", []) if f["location"].startswith("cache")]
    assert DB_URL_SECRET not in json.dumps(doc)


def test_terminal_footer(redis_url, capsys):
    seed_redis(redis.Redis.from_url(redis_url))
    assert cli.main(["scan", redis_url]) == 0
    out = capsys.readouterr().out
    assert "wrote no data; key access times were" in " ".join(out.split())
    assert OPENAI_KEY not in out and JWT not in out


def test_build_matches_cli(redis_url):
    seed_redis(redis.Redis.from_url(redis_url))
    assert {f.rule_id for f in build(scan(redis_url))} >= {"MX-H007", "MX-H010", "MX-T009"}
