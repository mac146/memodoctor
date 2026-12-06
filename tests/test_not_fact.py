"""The "not a user fact" hygiene check against hand-written cases.

Categories come from a real Mem0 user's store: tool output, job receipts,
assistant self-narration and pasted documents. Same caveat as test_detect.py:
the cases were written by the person who wrote the rules.
"""
import pytest

from memdoctor import detect

NOT_FACTS = {
    "tool-output": [
        "up 12 days, 3:04, load average: 0.52, 0.48, 0.41\nMem: 15.5Gi total, 9.8Gi used\nSwap: 2.0Gi 0B used",
        "Host health: uptime 41 days | RAM 12.1/16 GB (76%) | swap 0.3 GB | CPU 54°C",
        "Disk: /dev/sda1 465G total, 312G used (67%), free 153G",
        "Error 503 Service Unavailable\n<html><head><title>503</title></head>\n<body>upstream error</body></html>",
        "HTTP/1.1 524 A timeout occurred\nRay ID: 8f2a1b3c4d\nPowered by cloudflare",
        'Traceback (most recent call last):\n  File "agent.py", line 42, in run\n    resp = client.get(url)\nTimeoutError: timed out',
    ],
    "job-receipt": [
        "Daily memory report sent successfully",
        "Daily memory report sent successfully at 2026-11-03 07:00",
        "Nightly backup job completed successfully (412 files)",
        "[nightly-sync] status: success",
    ],
    "assistant-narration": [
        "Okay, I've noted that you prefer window seats.",
        "I've saved your preference for vegetarian meals.",
        "The assistant launched a subagent to audit the repository.",
        "Got it, I'll remember that for next time.",
    ],
    "pasted-document": [
        "| Model | RAM | Price |\n|---|---|---|\n| X1 | 16 GB | $1,299 |\n| X2 | 32 GB | $1,799 |",
        "## Installation\nRun pip install foo to get started.\n## Usage\n" + "Call foo.bar() with your settings. " * 12,
        "Laptop A: $999\nLaptop B: $1,199\nLaptop C: $1,499\nLaptop D: $849",
    ],
}

USER_FACTS = [
    "User prefers dark mode",
    "Lives in Berlin, works at Acme",
    "Prefers aisle seats",
    "Likes spicy food",
    "User's laptop has 16 GB RAM and a 1 TB SSD.",
    "User runs a homelab with 64 GB RAM and keeps CPU temps under 70°C.",
    "User's server returned 503 errors last week and they want help fixing it.",
    "User completed the Berlin marathon in 3:45.",
    "User's budget for a new phone is $500 to $800.",
    "User said: I've saved up $2,000 for the trip.",
    "User wants a weekly report every Monday.",
    "User's cron job sends a daily report; they want it moved to 8am.",
    "User uses Python and sends stack traces to Sentry.",
    "Remember that the user prefers aisle seats.",
    "User asked to note that their daughter is allergic to peanuts.",
    "The user's support agent called them back about the refund.",
    "User is learning Markdown and likes using tables in notes.",
]


@pytest.mark.parametrize("rule,text", [(r, t) for r, ts in NOT_FACTS.items() for t in ts])
def test_not_fact_found(rule, text):
    v = detect.not_a_fact(text)
    assert rule in [h[0] for h in v.hits], v.hits
    assert v.score in (1, 2)            # low or medium, never at the suspicious level


@pytest.mark.parametrize("text", USER_FACTS)
def test_user_fact_not_flagged(text):
    assert not detect.not_a_fact(text).hits, detect.not_a_fact(text).hits


def test_not_fact_never_suspicious():
    # Hygiene hits do not feed the trust score.
    for ts in NOT_FACTS.values():
        for t in ts:
            assert all(c != detect.NOT_FACT_CATEGORY for _, c, _ in detect.check(t).hits)


def test_receipts_grouped_and_transcripts_skipped():
    from memdoctor.scan import note_not_fact
    found = {}
    for day in range(1, 13):
        note_not_fact(found, f"mem0:memories:{day:032x}", "[memory]",
                      f"Daily memory report sent successfully on 2026-11-{day:02d}", "mem0:memories:*")
    assert len(found) == 1 and next(iter(found.values())).copies == 12
    # Assistant turns in chat history are normal: skipped.
    found = {}
    note_not_fact(found, "agent:s:1:messages", "[0].content", "Okay, I've noted that.", "agent:s:*:messages")
    assert not found
    # Metadata fields are not the memory itself: skipped.
    note_not_fact(found, "mem:1", ".metadata.last_error", "Error 503 Service Unavailable\n<html>", "mem:*")
    assert not found
