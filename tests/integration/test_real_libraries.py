"""memxray on data written by the real libraries (bench/real/ seeders).
Skipped unless the libraries are installed and the database env vars are set:

  pip install langgraph==1.2.25 langgraph-checkpoint-postgres==3.2.1 langgraph-checkpoint-redis==0.6.0
  pip install mem0ai==2.2.1        # optional, for the Mem0 test
"""
import importlib.util
import pathlib
import time

import pytest
import redis
from conftest import pg_db_url

from memxray.findings import build
from memxray.pg import scan_pg
from memxray.scan import scan

REAL = pathlib.Path(__file__).resolve().parents[2] / "bench" / "real"


def seeder(name):
    spec = importlib.util.spec_from_file_location(name, REAL / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def by_rule(findings):
    out = {}
    for f in findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def test_langgraph_redis(redis_url):
    pytest.importorskip("langgraph.checkpoint.redis")
    if not redis_url.rstrip("/").endswith("/0") and redis_url.count("/") > 2:
        pytest.skip("langgraph-checkpoint-redis needs database 0 (RediSearch)")
    seeder("seed_langgraph_redis").main(redis_url)
    time.sleep(2)
    r = redis.Redis.from_url(redis_url)
    before = {k: r.object("idletime", k) for k in r.scan_iter(count=1000)}
    rep = scan(redis_url)
    assert all(r.object("idletime", k) >= v for k, v in before.items())
    assert rep.access_times_unchanged is True
    f = by_rule(build(rep))
    assert [x.details["thread_id"] for x in f["MX-H007"]] == ["half-deleted"]
    assert "langgraph" in rep.libraries
    assert not [x for x in build(rep) if x.kind == "trust"]


def test_langgraph_postgres():
    pytest.importorskip("langgraph.checkpoint.postgres")
    url = pg_db_url("lg_real")
    seeder("seed_langgraph_pg").main(url)
    rep = scan_pg(url)
    f = by_rule(build(rep))
    assert [x.details["thread_id"] for x in f["MX-H007"]] == ["to-be-orphaned"]
    assert [x.location for x in f["MX-H008"]] == ["store"]
    assert [x.location for x in f["MX-H009"]] == ["store"]
    assert any(x.location.startswith("checkpoints [") and x.ref == ".metadata.api_key" for x in f["MX-T009"])
    assert {fam.name: fam.expires_with for fam in rep.families}["store_vectors"] == "store"
    assert all(fam.memory_like for fam in rep.families)


def test_mem0_postgres():
    pytest.importorskip("mem0")
    url = pg_db_url("m0_real")
    seeder("seed_mem0_pg").main(url)
    f = by_rule(build(scan_pg(url)))
    assert [(x.location, x.severity) for x in f["MX-H008"]] == [("mem0", "low")]
    assert f["MX-H009"][0].details["near_duplicates"] == 1
    assert len(f["MX-H010"]) == 1 and len(f["MX-T009"]) == 1
