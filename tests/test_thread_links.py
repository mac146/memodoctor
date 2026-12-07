"""Which Postgres tables memxray pairs up for the left-behind thread check (no database)."""
from memxray.pg import fred_role, is_history, memory_kind, thread_links


def test_fred_role_by_suffix_and_prefix():
    assert fred_role("v2_langgraph_checkpoint") == ("v2_", "langgraph_checkpoint")
    assert fred_role("langgraph_checkpoint_blob") == ("", "langgraph_checkpoint_blob")
    assert fred_role("v2_checkpoint_thread_owner") == ("v2_", "checkpoint_thread_owner")
    assert fred_role("mylanggraph_checkpoint") is None      # prefix must end with "_"
    assert fred_role("checkpoints") is None


def test_history_tables_skip_duplicate_checks_but_owner_does_not():
    assert is_history("checkpoint_writes") and is_history("v2_langgraph_checkpoint_write")
    assert not is_history("v2_checkpoint_thread_owner") and not is_history("store")


def test_memory_kind_recognises_fred_and_server_tables():
    assert memory_kind("v2_langgraph_checkpoint", {"thread_id": "varchar"}) == ("fred", None)
    assert memory_kind("thread", {"thread_id": "uuid", "metadata": "jsonb", "values": "jsonb"}) == \
        ("langgraph-server", None)
    assert memory_kind("thread", {"thread_id": "text", "title": "text"})[0] is None


def test_links_for_each_layout():
    scanned = {("public", t) for t in ("checkpoints", "checkpoint_blobs", "checkpoint_writes", "thread", "run")}
    scanned |= {("rt", "v2_langgraph_checkpoint"), ("rt", "v2_langgraph_checkpoint_blob"),
                ("rt", "v2_checkpoint_thread_owner")}
    links = thread_links(scanned, {("public", "thread")})
    assert ("public", "checkpoints", "checkpoint_blobs", ("thread_id", "checkpoint_ns")) in links
    assert ("public", "thread", "run", ("thread_id",)) in links
    assert ("public", "thread", "checkpoint_blobs", ("thread_id",)) in links
    assert ("rt", "v2_langgraph_checkpoint", "v2_langgraph_checkpoint_blob", ("thread_id", "checkpoint_ns")) in links
    assert ("rt", "v2_langgraph_checkpoint", "v2_checkpoint_thread_owner", ("thread_id",)) in links
    # Tables that were not scanned are not paired.
    assert not any(c == "v2_langgraph_checkpoint_write" for _, _, c, _ in links)
    # An app table named thread is not a root unless recognised as LangGraph Server's.
    assert not any(p == "thread" for _, p, _, _ in thread_links(scanned))
