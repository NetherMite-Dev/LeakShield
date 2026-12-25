# Contributing to LeakShield

Contributions are welcome. Whether you want to add new secret regexes, tune entropy thresholds, or add CLI flags:

1. Fork `NetherMite-Dev/LeakShield` and create a feature branch (`git checkout -b feat/new-detector`).
2. Keep `index.html` and `cli/leakshield.mjs` 100% offline with zero external CDN or npm dependencies.
3. Validate JavaScript syntax (`node --check cli/leakshield.mjs` and extracted inline script) before opening a pull request.
4. Use conventional commit messages (`feat:`, `fix:`, `docs:`, `refactor:`).
