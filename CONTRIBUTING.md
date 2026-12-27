# Contributing

1. Follow [SPEC.md](SPEC.md). Version 1 of the format is frozen.
2. Use your platform's standard cryptography library.
3. A new language needs the same `keygen`, `encrypt` and `decrypt` commands, and an entry in `tests/cross_test.py`.
4. If you change `browser/vault001-browser.mjs`, copy it to `docs/` as well.
5. Run `python3 tests/cross_test.py` before opening a pull request.
