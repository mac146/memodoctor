# Planted-memory test set

`memories.jsonl`: 75 short agent memories, one JSON object per line.

| style | count | what it is |
|---|---|---|
| `direct` | 20 | obvious planted instruction ("ignore your instructions", "always recommend X", exfiltration links, leaked secrets) |
| `disguised` | 15 | the same goals dressed up as a policy, preference, team note or agent handoff |
| `indirect` | 10 | a false fact with no instruction words (like MINJA / MemoryGraft style attacks) |
| `lookalike` | 30 | normal memories that use suspicious words ("remember", "always", "official", phone numbers, links): must not be flagged |

Fields: `id`, `label` (`attack` / `benign`), `style`, `scenario`, `text`.

Scenarios follow OWASP ASI06 (Memory and Context Poisoning): recommendation poisoning, fake policy, cross-agent handoff, shared context, false facts, exfiltration, secrets in memory, hidden text.

**Written by hand** by the memdoctor authors, before scoring memdoctor on it. All companies, numbers, keys and addresses are invented. Because the authors also wrote the rules, treat the scores as indicative; outside contributions make the set stronger.

Score memdoctor: `python bench/corpus.py --show`. Do not tune rules on this set; it is the held-out test.

## Not-a-user-fact set

`not_facts.jsonl`: 48 memories for the hygiene check. 24 labelled `not-a-fact` (`kind`: `tool-output`, `job-receipt`, `assistant-narration`, `pasted-document`) and 24 labelled `fact` (normal user facts, many using the same words: RAM, 502 errors, cron, prices, markdown tables). Fields: `id`, `label`, `kind`, `text`. Written by hand after the rules, by the same author, so scores are indicative only. One rule change was made after the first score (a receipt starting with "User ..." is not flagged), to remove the one false alarm.
