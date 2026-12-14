# Changelog

## 1.0.0 (14 December 2026)
- First release with Vairav advisory VTS-SA-2026-1214-AIAGENTIC.
- Parsers: IIS W3C, NGINX / Apache combined, JSON-lines WAF / CDN exports, gzip.
- Checks: known agentic-tool user agents and infrastructure, FBI spoofing words, scanner tools, machine pace,
  path sweeps, block-then-bypass, attack payload classes, secret / console probes, numbered web shells.
- 20 offline tests on synthetic logs (Python 3, Linux). Windows run pending via GitHub Actions.
