# AI-Agent-WebLog-Hunt

Read-only hunt for **AI-agent (agentic) attack traffic** in web server and WAF logs.
Companion tool to the Vairav security advisory **VTS-SA-2026-1214-AIAGENTIC**, *AI-Driven and Agentic Cyber Attacks:
Threat Landscape, WAF Limits and Defences* (14 December 2026).

Agentic attack frameworks such as ARTEX, PentAGI, CAIRN and CyberStrikeAI run reconnaissance and exploitation at machine
speed. Google's Threat Intelligence Group notes that they "trade stealth for velocity": the first hours of an attack are
loud in web and WAF logs. This script looks for that noise.

## What it checks

| Check | Level | Basis |
|---|---|---|
| ARTEX / fork user agents: `artex*`, `norma/*`, `Mozilla/5.0 (ARTEX)`, `spa-api-recon`, `artex-auth-pentest` | critical | Microsoft, ReversingLabs, FBI PSA I-120526-PSA |
| Published ARTEX infrastructure: 179.43.140.215 (panel), 179.43.175.22 (C2) | critical | eSentire |
| **Block-then-bypass**: 20+ WAF blocks (403/406/429 or a block/deny action) in 10 minutes, then a 2xx/3xx on an attack-like request within 40 minutes | critical | Cloudflare and F5 on adaptive payload mutation |
| User agents claiming `security-scan` or `authorized` | suspicious | FBI spoofing pattern |
| Scanner tools agents drive: sqlmap, Nuclei, Katana, Hydra, ffuf, Nmap | suspicious | Trellix |
| Machine pace: 120+ requests in one minute from one client | suspicious | FBI, F5 |
| Path sweep: 200+ distinct paths in 10 minutes | suspicious | Vairav |
| Attack payloads (5+): SQLi, XSS, traversal, command injection, SSRF to cloud metadata (incl. trailing-dot and decimal forms), Log4j | suspicious | OWASP classes; Cloudflare SSRF finding |
| Probes for 3+ secrets / consoles: `.env`, `.git`, `web.config`, `appsettings.json`, backups, swagger / openapi, actuator, MCP endpoints | suspicious | Akamai, FBI |
| Numbered short-lived shells: `sh1.aspx`, `sh2.aspx` ... | suspicious | Microsoft, FBI |

Generic client libraries (python-requests, Go-http-client, curl) are listed for context but never flagged on their own.

## Requirements

Python 3.8 or later, standard library only. Windows, Linux or macOS. No network access is used.

## Usage

```bash
# A folder of IIS logs on a Windows server
python ai_agent_weblog_hunt.py C:\inetpub\logs\LogFiles --out-dir C:\IR\aihunt

# NGINX / Apache logs (rotated .gz included) and a WAF export
python3 ai_agent_weblog_hunt.py /var/log/nginx ./waf-export.jsonl --json

# Last 90 days only, ignoring your own authorised scanner
python3 ai_agent_weblog_hunt.py ./logs --since 2026-09-15 --exclude 10.20.0.0/24
```

Options: `--json`, `--out-dir DIR` (report.json + findings.csv), `--since YYYY-MM-DD`, `--exclude IP/CIDR` (repeatable),
`--burst-per-min N` (120), `--paths-per-10min N` (200), `--block-threshold N` (20).

Supported formats, detected per line:
- IIS W3C extended (uses the `#Fields:` header; `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)`)
- NGINX / Apache common and combined
- JSON lines from WAFs and CDNs (AWS WAF, Cloudflare Logpush, Azure Application Gateway, Elastic / ECS and similar
  field names). Blocked requests are recognised from the status code or an action field containing block / deny / drop /
  challenge / reject.

Behind a load balancer or CDN, make sure the log holds the real client IP (X-Forwarded-For), or run the script on the
WAF / CDN logs instead.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No indicators in the logs read |
| 2 | Suspicious activity: review |
| 3 | Known agentic-tool indicators or block-then-bypass: investigate now |
| 4 | Undetermined: no log lines could be parsed |

## Notes and limits

- Read-only. Query values whose names look like tokens, keys, passwords or sessions are redacted in the output, but
  reports can still contain sensitive paths: handle them as confidential.
- User agents and infrastructure change often; Microsoft notes ARTEX also uses ordinary user agents. A clean result does
  not prove that no AI-driven activity took place. Web logs do not show what happens on the host after a break-in: for
  IIS servers also run [NemesIIS-ARTEX-Hunt](https://github.com/3tternp/NemesIIS-ARTEX-Hunt).
- Thresholds are starting points. Busy APIs, health checks and your own monitoring may exceed them: tune them or use
  `--exclude`.
- Tested with 20 offline tests on synthetic logs, Python 3 on Linux. The GitHub Actions workflow runs the tests on
  Windows, Linux and macOS with Python 3.9 and 3.12.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Sources

Google Threat Intelligence Group (16 Nov 2026), FBI PSA I-120526-PSA (5 Dec 2026), Microsoft Threat Intelligence (ARTEX,
25 Nov 2026), ReversingLabs (ARTEX detection strategies), eSentire (NemesIIS / ARTEX panel), Trellix (9 Dec 2026),
F5 Labs (23 Nov 2026), Cloudflare (adaptive AI WAF testing, 29 Sep 2026), Akamai (30 Oct 2026). Full references are in
the advisory.

## Licence

MIT. Provided as is, without warranty. Vairav Cyber Threat Intelligence Team.
