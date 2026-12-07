"""Integration tests against a real Redis and a real Postgres.

Skipped unless these are set (CI sets them; see .github/workflows/tests.yml):

  MEMXRAY_TEST_REDIS_URL  e.g. redis://localhost:6379/0     (Redis 8: RedisJSON is built in)
  MEMXRAY_TEST_PG_URL     e.g. postgresql://postgres:pw@localhost:5432/postgres   (pgvector image)

WARNING: the Redis tests FLUSH the database in MEMXRAY_TEST_REDIS_URL, and the
Postgres tests create and drop databases named mx_it_*. Never point them at
data you care about.
"""
import os
import re

import pytest

REDIS_URL = os.environ.get("MEMXRAY_TEST_REDIS_URL")
PG_URL = os.environ.get("MEMXRAY_TEST_PG_URL")


@pytest.fixture
def redis_url():
    if not REDIS_URL:
        pytest.skip("set MEMXRAY_TEST_REDIS_URL to run the Redis integration tests")
    import redis
    redis.Redis.from_url(REDIS_URL).flushdb()
    yield REDIS_URL


@pytest.fixture
def admin_redis(redis_url):
    import redis
    r = redis.Redis.from_url(redis_url)
    yield r
    for user in r.acl_users():
        if user.startswith("mx_it_"):
            r.acl_deluser(user)


def pg_db_url(name: str) -> str:
    """A fresh, empty database mx_it_<name> on the test server; returns its URL."""
    if not PG_URL:
        pytest.skip("set MEMXRAY_TEST_PG_URL to run the Postgres integration tests")
    import psycopg
    db = f"mx_it_{name}"
    with psycopg.connect(PG_URL, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)')
        c.execute(f'CREATE DATABASE "{db}"')
    return with_db(PG_URL, db)


def with_db(url: str, db: str) -> str:
    return re.sub(r"(postgres(?:ql)?://[^/]+)(/[^?]*)?", lambda m: f"{m.group(1)}/{db}", url, count=1)
