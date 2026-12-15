# 🛡️ AI-Agent-WebLog-Hunt

Hunt for **automated and agentic-tool attack patterns** in web server and WAF logs. Version 1.0.0.
Companion tool to the Vairav security advisory **VTS-SA-2026-1214-AIAGENTIC**, *AI-Driven and Agentic Cyber Attacks:
Threat Landscape, WAF Limits and Defences* (version 1.0, 15 December 2026).

Agentic attack frameworks such as ARTEX, PentAGI, CAIRN and CyberStrikeAI can run reconnaissance and exploitation at
machine speed, and their default settings are often noisy (Google Threat Intelligence Group: they "trade stealth for
velocity"). This script looks for that noise. It cannot see quiet, distributed or valid-session abuse, and it cannot tell
whether an AI model directed the traffic.

## 🔎 What a result means

This tool identifies configured patterns in supported log formats. **A result with no findings means only that no rules
matched the records successfully processed.** Review skipped files, parsing failures, timestamp coverage, field
availability and log gaps (the `coverage` section) before interpreting the output. Findings require analyst validation
and do not independently establish AI involvement, a successful WAF bypass or a compromise. HTTP 403 / 406 / 429 can come
from the application rather than the WAF, and a 2xx can still be an error or challenge page.

## 🧭 What it checks

| Check | Level | Basis |
|---|---|---|
| ARTEX / fork user agents: `artex` as a word, `norma/*`, `Mozilla/5.0 (ARTEX)`, `spa-api-recon`, `artex-auth-pentest` | high | Microsoft, ReversingLabs, FBI PSA I-120526-PSA. Spoofable; authorised tests can produce them |
| Published infrastructure: 179.43.140.215, 179.43.175.22 (eSentire); 38.244.50.120, 85.11.167.52 (FBI FLASH-20261113-001) | high | Validate current ownership before acting: cloud and VPS addresses are reassigned |
| **Probing then allowed**: 20+ blocked responses (403/406/429 or a block/deny action) in 10 minutes, then a 2xx/3xx on an attack-like request within 40 minutes | high | Possible bypass, unverified. Confirm with origin and application evidence (Cloudflare, F5 on adaptive payloads) |
| User agents containing `security-scan` or `authorized` | review | FBI spoofing words; legitimate products use them too |
| Scanner tools: sqlmap, Nuclei, Katana, Hydra, ffuf, Nmap | review | Trellix; may be your own approved scan |
| Request burst: 120+ requests in one minute from one client | review | Automation, not proof of AI or malice |
| Path sweep: 200+ distinct paths in 10 minutes | review | Vairav |
| Attack-like payloads (5+): SQLi, XSS, traversal, command injection, SSRF to cloud metadata, Log4j | review | OWASP classes |
| Probes for 3+ secrets / consoles: `.env`, `.git`, `web.config`, `appsettings.json`, backups, swagger / openapi, actuator, MCP endpoints | review | Akamai, FBI |
| Numbered script names: `sh1.aspx`, `sh2.aspx` ... | review | Microsoft, FBI |

Thresholds are starting points, not universal limits: calibrate per application. Generic client libraries (python-requests, Go-http-client, curl) are listed for context but never flagged on their own.

## ⚙️ Requirements and behaviour

Python 3.9 or later, standard library only. Tested by Vairav on Linux with Python 3.9, 3.11, 3.12 and 3.13 (42 tests); see `TEST-REPORT.md`.
The GitHub Actions workflow also runs the tests on Windows and macOS; check the Actions tab for a passing run of the
release you use, because a workflow file alone is not evidence that the tests passed.

- Never modifies the logs it reads. Makes no network connections.
- Writes files only when `--out-dir` is given: `report.json` and `findings.csv` in that folder. CSV cells that would be
  read as spreadsheet formulas are prefixed with `'`.
- Query values whose names look like tokens, keys, passwords, OTPs, card data or sessions are redacted in samples, but
  reports can still contain sensitive paths: handle them as confidential.
- Prefer running on an approved investigation workstation against **copies** of the logs. Verify the release checksum
  (`SHA256SUMS`) before running it on sensitive systems.

## ▶️ Usage

```bash
# A folder of IIS logs on a Windows server
python ai_agent_weblog_hunt.py C:\inetpub\logs\LogFiles --out-dir C:\IR\aihunt

# NGINX / Apache logs (rotated .gz included) and a WAF export
python3 ai_agent_weblog_hunt.py /var/log/nginx ./waf-export.jsonl --json

# Last 90 days only, ignoring your own authorised scanner
python3 ai_agent_weblog_hunt.py ./logs --since 2026-07-01 --exclude 10.20.0.0/24
```

Options: `--json`, `--out-dir DIR` (report.json + findings.csv), `--since YYYY-MM-DD`, `--exclude IP/CIDR` (repeatable,
your approved scanners and monitors), `--trusted-proxy IP/CIDR` (repeatable, see below), `--burst-per-min N` (120),
`--paths-per-10min N` (200), `--block-threshold N` (20), `--max-reject-ratio R` (0.2).

Supported formats, detected per line:
- IIS W3C extended (uses the `#Fields:` header; `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)`)
- NGINX / Apache common and combined
- JSON lines from WAFs and CDNs (AWS WAF, Cloudflare Logpush, Azure Application Gateway, Elastic / ECS and similar
  field names). Blocked requests are recognised from the status code or an action field containing block / deny / drop /
  challenge / reject.

Client IP: the script uses the connecting peer address. It uses X-Forwarded-For only when the peer is one of your own
proxies listed with `--trusted-proxy`, and then takes the right-most address that is not a trusted proxy. Behind a CDN
without that option, many users collapse into a few CDN addresses: pass `--trusted-proxy` or run the script on the
WAF / CDN logs instead. Shared NAT can also merge unrelated users into one "client".

## 🖥️ Desktop window (GUI)

Prefer clicking to typing? Run `python3 hunt_gui.py` (Windows: double-click `Run-Hunt-GUI.bat`). Needs Python 3.9+ with
tkinter, which the standard Windows and macOS installers include (Debian / Ubuntu: `sudo apt install python3-tk`).

1. 📂 **Add log files or a folder** (IIS, NGINX, Apache, WAF exports, `.gz`).
2. 🗓️ Optionally set a **start date**, your own **scanners to exclude** and your **trusted proxies**.
3. ▶️ Press **Run analysis**.
4. 🟢🟡 Read the **completeness banner first** (green = COMPLETE, amber = INCOMPLETE), then the verdict, coverage and the
   findings table. Click a row to see the reasons and sample requests. 💾 *Save report as JSON* keeps the result.

The window runs the same script as the command line and shows its results; it adds no analysis of its own, only reads
logs, and writes files only if you choose a report folder. Findings are leads, not proof.

## 🚦 Exit codes

| Code | Meaning |
|---|---|
| 0 | Analysis complete; no configured pattern matched the parsed records |
| 2 | Review-level findings |
| 3 | High-priority findings needing prompt analyst review (not by itself proof of AI use, bypass or compromise) |
| 4 | Nothing analysed: no records parsed, or all filtered out |
| 5 | Incomplete analysis with no findings: read errors, skipped files, files with more than 20% unparsed lines, or no timestamps |

**Severity and completeness are separate results.** Exit codes 2 and 3 can still accompany skipped, unreadable or partly
unparsed input. Whatever the exit code, always read the completeness status first: the JSON has `"completeness"`
(`COMPLETE` / `INCOMPLETE`) and `"complete"` (true / false), the readable report prints a `COMPLETENESS:` line (with an
arrow when incomplete), and the verdict gets an `[INCOMPLETE ANALYSIS ...]` suffix when findings were produced from
incomplete input. Findings (2 / 3) take precedence over 5. The `coverage` block lists files
discovered / read / skipped / with errors, records total / parsed / rejected, formats, the UTC time range covered, records
without timestamps or user agents, and every coverage problem.

## ⚠️ Notes and limits

- User agents and infrastructure change often; Microsoft notes ARTEX also uses ordinary user agents. A result with no findings
  does not show that no malicious or AI-driven activity took place. Web logs do not show what happens on the host after a break-in: for
  IIS servers also run [NemesIIS-ARTEX-Hunt](https://github.com/3tternp/NemesIIS-ARTEX-Hunt).
- Thresholds are starting points. Busy APIs, health checks and your own monitoring may exceed them: tune them or use
  `--exclude`.
- Web logs cannot show endpoint persistence or full compromise status, and web logs alone cannot reliably establish that a session was stolen; use them with identity,
  cloud and endpoint telemetry.
- Never block automatically on a generic match (python-requests, Go-http-client, the word "authorized", a default port or
  a shared service domain).

## ✅ Tests

```bash
python -m unittest discover -s tests -v
```

The tests use synthetic logs only and cover: IIS W3C, combined, JSON and gzip parsing; malformed and corrupt input;
skipped files; incomplete-analysis states; IPv6; mixed time zones and out-of-order records; rotated file names;
X-Forwarded-For handling with and without trusted proxies; benign automation (a once-a-minute health check);
CSV formula neutralisation; secret redaction; and a 100,000-line file.

## 📦 Release

Use a tagged release (`v1.0.0`), not the moving default branch, and compare the script's SHA-256 with `SHA256SUMS`.
`TEST-REPORT.md` records the tested script hash and the test output per Python version. Release evidence (commit hash,
tag, Actions run URL) is listed in `RELEASE.md`.

## 📚 Sources

Google Threat Intelligence Group (16 Nov 2026), FBI PSA I-120526-PSA (5 Dec 2026), Microsoft Threat Intelligence (ARTEX,
25 Nov 2026), ReversingLabs (ARTEX detection strategies), eSentire (NemesIIS / ARTEX panel), Trellix (9 Dec 2026),
F5 Labs (23 Nov 2026), Cloudflare (adaptive AI WAF testing, 29 Sep 2026), Akamai (30 Oct 2026). Full references are in
the advisory.

## 📄 Licence

MIT. Provided as is, without warranty. Vairav Cyber Threat Intelligence Team.
