# Checks

## Before every commit

Run all three, and fix what they report until they pass:

- `make lint` — pre-commit with ruff, ty. Its hooks fix some files in place and then fail: run it again
- `make crap` — the full test suite, then the CRAP score of every function (about a minute). While you work, run single files with `uv run pytest tests/test_<module>.py`
- `make mutation` — the mutation gate (up to a few minutes). Run it once, last, when the other two pass. If mutants survive, handle them as `CLAUDE.md` says, then run only those again, or all mutants of a function you edited. Do not commit until the mutants it named are handled

## One test, for the verifier

Never the whole suite, `make` or the mutation gate:

```
.venv/bin/python -m pytest -q -p no:cacheprovider -o addopts= tests/test_<module>.py
```
