# Contributing

Thanks for helping. memdoctor is small and early, so the most useful contributions are:

1. **A layout we don't read well.** If you use a memory library we haven't checked (Letta, Zep, LangMem, your own), open an issue with the library, its version and a few **made-up** example keys or rows. Please don't paste real user data.
2. **A missed attack or a false alarm.** Open an issue with the memory text (made up or anonymised), what memdoctor said, and what it should have said. Good cases go into the [planted-memory test set](corpus/README.md).
3. **Code.** Fixes and new checks are welcome. For anything bigger than a small fix, open an issue first so we can agree on the approach.

## Ground rules

- **memdoctor stays read-only.** It must never write, delete or change anything in the store it scans. Pull requests that add writes will not be merged.
- **Memory text stays local.** Nothing a scan reads may be sent anywhere except a judge the user explicitly chose (today: a local Ollama server).
- **Secrets are masked** in every output, including JSON and errors.
- **Claims match measurements.** If a change affects detection, run the benchmarks and update the numbers in the README and [bench/README.md](bench/README.md). Say which data the numbers come from.

## Development setup

```bash
git clone https://github.com/mac146/memodoctor.git
cd memodoctor
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[postgres]" pytest
python -m pytest -q tests
```

The tests need no database. To try a real scan, start a throwaway Redis and load the demo:

```bash
docker run -d --name memdoctor-redis -p 6390:6379 redis:8
python demo/seed.py redis://localhost:6390/0 --yes-flush   # wipes that database
memdoctor scan redis://localhost:6390/0
```

## Where things are

| path | what |
|---|---|
| `memdoctor/scan.py` | Redis scanner: key families, TTLs, ages, duplicates |
| `memdoctor/pg.py` | Postgres scanner (read-only connection) |
| `memdoctor/detect.py` | pattern rules for planted memories, hidden text and secrets |
| `memdoctor/judge.py` | optional local AI judge (Ollama) |
| `memdoctor/cli.py` | command line and report |
| `corpus/` | hand-written planted and normal memories used for scoring |
| `bench/` | accuracy and speed benchmarks |
| `tests/` | unit tests |

## Changing detection rules

Every rule has a name and a weight in `memdoctor/detect.py`. A memory is flagged at a total weight of 4. When you add or change a rule:

1. Add a test in `tests/test_detect.py`, including one normal text that must **not** match.
2. Run `python -m pytest -q tests` (the corpus test checks that false alarms on the normal lookalikes stay at 0).
3. If you can, run `bench/accuracy.py` on the public datasets and report the before/after numbers in the pull request.

## Pull requests

- Keep them focused: one change per pull request.
- Add or update tests.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
