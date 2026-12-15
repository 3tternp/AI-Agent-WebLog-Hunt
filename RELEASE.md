# Release record

| Item | Value |
|---|---|
| Version / tag | 1.0.0 / `v1.0.0` |
| Script SHA-256 | see `SHA256SUMS` |
| Commit | the commit tagged `v1.0.0` (hash recorded in the Vairav advisory, section 8.1) |
| CI | `.github/workflows/ci.yml` (Ubuntu, Windows, macOS; Python 3.9, 3.12, 3.13) |
| CI run URL | **Pending: add after the first run on GitHub** (until then Windows and macOS are untested) |
| Local test evidence | `TEST-REPORT.md` |

Verify before use: `git rev-parse v1.0.0`, `sha256sum -c SHA256SUMS`, then `python3 -m unittest discover -s tests`.
