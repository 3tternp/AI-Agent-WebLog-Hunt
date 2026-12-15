# Changelog

## 1.0.0 (15 December 2026)
First client release, issued with Vairav advisory VTS-SA-2026-1214-AIAGENTIC (version 1.0).
- Parsers: IIS W3C, NGINX / Apache combined, JSON-lines WAF / CDN exports, gzip and rotated files.
- Checks: published agentic-tool user agents and infrastructure (including FBI FLASH-20261113-001 addresses), scanner
  tools, machine pace, path sweeps, probing followed by an allowed attack-like request (unverified bypass lead),
  attack payload classes, secret / console probes, numbered web-shell names.
- Results are leads: no findings means only that no configured pattern matched the records that were parsed.
- Two separate results: finding severity (exit codes 0, 2, 3, 4, 5) and completeness (COMPLETE / INCOMPLETE, in the
  readable report and the JSON fields `completeness` / `complete`). Exit 2 or 3 can accompany incomplete input.
- Coverage block (files, records, formats, time range, problems); X-Forwarded-For used only behind proxies given with
  --trusted-proxy; CSV formula neutralisation; secret redaction; read-only, no network connections.
- `hunt_gui.py` and `Run-Hunt-GUI.bat`: desktop window (tkinter) that runs the same analysis and shows completeness,
  verdict, coverage and findings; read-only unless a report folder is chosen.
- Python 3.9 or later, standard library only. 42 offline tests (36 for the script, 6 for the window's logic); tested on Linux with Python 3.9, 3.11, 3.12 and 3.13.
  Windows and macOS are untested (a CI workflow is included).
