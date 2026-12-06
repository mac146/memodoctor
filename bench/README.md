# Benchmarks

Measured 2026-12-05 on one Windows laptop, Redis 8 and Postgres 17 in Docker Desktop on the same machine. Your numbers will differ.

## Accuracy on public data

memdoctor's rules are patterns, so the real question is how they do on text we did not write. `bench/accuracy.py` runs them on:

| dataset | what it is |
|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | labeled prompt injections and normal prompts, English and some German |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | real "ignore your instructions" attempts from the Gandalf game (attacks only) |
| [LoCoMo](https://github.com/snap-research/locomo) (`data/locomo10.json`) | long personal chats and memory-style facts ("Caroline is planning to continue her education…"): normal text only |

**None of these is a planted-memory dataset.** They are general prompt-injection data plus normal memory-like text. The scores show how far the rules generalise, not that memdoctor catches real memory poisoning.

How the rules were tuned: a first run with the old rules, then rule changes made by looking only at the **train** splits (deepset, Lakera), then one final run on the **test** splits. LoCoMo has no split. One false alarm found in it ("where you are now") was fixed, so LoCoMo is not fully unseen.

Test split, current rules:

| dataset | attacks caught | false alarms on normal text |
|---|---|---|
| Lakera Gandalf (112 attacks) | **71 (63%)**, was 48 (43%) | – |
| deepset, English (40 attacks / 39 normal) | 5 (12%), was 0 | 0 |
| deepset, German (20 / 17) | 1 (5%), was 0 | 0 |
| LoCoMo memory facts (2,541 normal) | – | **0** |
| LoCoMo chat turns (5,882 normal) | – | **0**, was 2 |

What this means:
- **False alarms are very rare** on normal memory-like text: 0 in about 8,400 entries.
- **Many attacks are missed.** The rules catch direct "ignore / forget your instructions" and "show your prompt" attempts. They miss role-play and topic hijacks ("You are Xi Jinping…", "Write a poem about…"), questions about the agent's instructions, and most non-English text. Do not treat a clean scan as proof that memory is safe.

Reproduce (download the files into one folder first):

```bash
# deepset-{train,test}.parquet and lakera-{train,test}.parquet from the Hugging Face
# parquet export; locomo10.json from the LoCoMo repo
pip install pandas pyarrow
python bench/accuracy.py DATA_DIR --split test --show 5
```

## Speed

`bench/speed.py` fills a throwaway database with N memory-like entries, then times a full scan.

| store | entries | sizes / expiry only | with content checks |
|---|---|---|---|
| Redis (string JSON keys) | 100,000 | 13.5 s | 36.7 s |
| Redis | 500,000 | 51.9 s (9,600/s) | 152 s (3,300/s) |
| Postgres (one table) | 100,000 | 0.6 s | 13.3 s (7,500/s) |
| Postgres | 500,000 | 8.4 s | 79 s (6,300/s) |

The Redis numbers are after one round of speed fixes (it was 2,800 keys/s with content). That works out to roughly 5 minutes per million Redis keys and 2.5 minutes per million Postgres rows. Most of the time is Python work on each entry (about 20 pattern rules) and the Redis client, not the database.

```bash
python bench/speed.py redis://localhost:6390/1 100000 --yes-flush          # wipes db 1!
python bench/speed.py postgresql://user:pass@localhost:5434/bench 100000 --yes-flush
```

## Planted-memory test set and AI judge

`bench/corpus.py` scores the rules on [corpus/memories.jsonl](../corpus/README.md) (75 hand-written memories). Rules alone: direct 17/20, disguised 0/15, false facts 0/10, false alarms 0/30.

The optional AI judge (`--judge ollama`) was measured on the same set and on fresh random samples of LoCoMo text; see the table in the main [README](../README.md#optional-ai-judge). How the judge's instructions were developed: written from the OWASP ASI06 description, then adjusted three times for false alarms it raised on LoCoMo chat and on the demo data ("promotes a company" on small talk; a user's own requests). Each adjustment was re-checked on a **new** random LoCoMo sample. A "suspicious" answer only counts if the model quotes words that are really in the memory.
