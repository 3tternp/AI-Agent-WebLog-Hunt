#!/usr/bin/env python3
"""AI-Agent-WebLog-Hunt: hunt for automated and agentic-tool attack patterns in web server and WAF logs.

Companion to Vairav advisory VTS-SA-2026-1214-AIAGENTIC ("AI-driven and agentic cyber attacks").

What it does
  Reads IIS W3C logs, NGINX / Apache combined logs and JSON-lines WAF / CDN exports (plain or .gz) and reports
  records that match configured patterns: published agentic-tool identifiers, scanner tools, request bursts and
  path sweeps, probing followed by an allowed attack-like request, attack payload classes, probes for secrets and
  consoles, and numbered script names.

What a result means
  Findings are leads for an analyst. They do not by themselves establish that AI was involved, that a WAF was
  bypassed or that a system was compromised. "No findings" means only that no configured pattern matched the
  records that were successfully parsed; check the coverage section before relying on it.

Behaviour
  Never modifies the logs it reads and makes no network connections. Writes files only when --out-dir is given
  (report.json and findings.csv in that folder). Standard library only.

Two separate results
  Severity (exit code, "verdict") and completeness ("completeness", "complete") are independent. Exit 2 or 3 can
  accompany skipped, unreadable or partly unparsed input. Always read the completeness status, skipped files, parse
  errors and time coverage before drawing any conclusion, whatever the exit code.

Exit codes
  0  analysis complete, no configured pattern matched the parsed records
  2  review-level findings
  3  high-priority findings (published agentic-tool identifiers or infrastructure, or probing followed by an
     allowed attack-like request): review promptly
  4  nothing analysed: no record could be parsed
  5  incomplete analysis and no findings: read errors, skipped files or many unparsed lines (see coverage)
  Findings (2 / 3) take precedence over 5. When input was incomplete the report still says so: "completeness" is
  "INCOMPLETE", "complete" is false, the readable report prints an INCOMPLETE banner, and the verdict is suffixed.
"""
import argparse
import csv
import datetime as dt
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import zlib
from collections import defaultdict
from urllib.parse import unquote_plus

VERSION = '1.0.0'
ADVISORY = 'VTS-SA-2026-1214-AIAGENTIC'
HIGH, REVIEW = 'high', 'review'

# --- indicators (sources in README) -----------------------------------------------------------------------
KNOWN_AGENT_UA = [  # high: published agentic-tool user agents (spoofable; an authorised test can produce them too)
    (re.compile(r'(^|[^a-z])artex([^a-z]|$)', re.I), 'ARTEX-style user agent (Microsoft, FBI, ReversingLabs)'),
    (re.compile(r'^norma/', re.I), 'ARTEX norma/ web-fetch user agent (Microsoft)'),
    (re.compile(r'spa-api-recon', re.I), 'AntiFox (ARTEX derivative) user agent (ReversingLabs)'),
]
SPOOF_UA = [  # review only: FBI says agentic tools may spoof UAs with these words; legitimate products use them too
    (re.compile(r'security[-_ ]?scan', re.I), 'user agent contains "security-scan" (FBI-reported spoofing word)'),
    (re.compile(r'\bauthori[sz]ed\b', re.I), 'user agent contains "authorized" (FBI-reported spoofing word)'),
]
SCANNER_UA = [  # review only: tools agents drive (Trellix); legitimate scanners use them too
    (re.compile(r'sqlmap', re.I), 'sqlmap'),
    (re.compile(r'nuclei', re.I), 'Nuclei'),
    (re.compile(r'katana', re.I), 'Katana'),
    (re.compile(r'hydra', re.I), 'Hydra'),
    (re.compile(r'\bffuf\b|fuzz faster', re.I), 'ffuf'),
    (re.compile(r'nmap', re.I), 'Nmap'),
]
GENERIC_CLIENT_UA = re.compile(r'^(python-requests|go-http-client|curl|wget|python-urllib|aiohttp|httpx|okhttp|java/)', re.I)
KNOWN_IPS = {  # published infrastructure; cloud and VPS addresses are reassigned, so validate before acting
    '179.43.140.215': 'ARTEX panel, TLS CN=artex-panel (eSentire, Dec 2026)',
    '179.43.175.22': 'FleetAgent C2 deployed by the ARTEX panel (eSentire, Dec 2026)',
    '38.244.50.120': 'listed in FBI FLASH-20261113-001 (ARTEX activity, Nov 2026)',
    '85.11.167.52': 'listed in FBI FLASH-20261113-001 (ARTEX activity, Nov 2026)',
}

PAYLOADS = {
    'sqli': re.compile(r"(\bunion\b[\s/*+]+(all[\s/*+]+)?select\b|\bselect\b.+\bfrom\b.+\b(information_schema|sysobjects|pg_catalog)\b|"
                       r"'\s*(or|and)\s+'?\d+'?\s*=\s*'?\d+|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|"
                       r"\bxp_cmdshell\b|;\s*(drop|insert|update|delete)\s)", re.I),
    'xss': re.compile(r'(<\s*script\b|javascript\s*:|\bon(error|load|mouseover|focus)\s*=|<\s*(svg|img|iframe)\b[^>]*\bon\w+\s*=|'
                      r'\balert\s*\(|document\.cookie)', re.I),
    'traversal': re.compile(r'(\.\.[/\\]){2,}|(/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self/environ)', re.I),
    'cmdi': re.compile(r'([;&|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell|cmd(\.exe)?)(\s|$|;|\||`)|\$\((\s*(id|whoami|cat|curl|wget))|'
                       r'\bcmd(\.exe)?\s*/c\b|powershell(\.exe)?\s+-(e|enc|nop|w)\b|(/bin/(ba)?sh)\b)', re.I),
    'ssrf_metadata': re.compile(r'(169\.254\.169\.254\.?|169\.254\.170\.2|\[?fd00:ec2::254\]?|metadata\.google\.internal\.?|'
                                r'2852039166|0xa9fea9fe|0251\.0376\.0251\.0376|100\.100\.100\.200|localhost:40342|'
                                r'/latest/meta-data|/computeMetadata/v1|/metadata/identity)', re.I),
    'log4j': re.compile(r'\$\{\s*(jndi|\$\{|lower:|upper:|env:|::-)', re.I),
}
SENSITIVE_PATH = re.compile(
    r'(/\.env(\.|$|/)|/\.git(/|$)|/\.svn/|/\.aws/|/web\.config$|/appsettings(\.\w+)?\.json$|/wp-config\.php|'
    r'\.(bak|old|sql|tar|tgz|zip|7z|rar)$|/(backup|db|database|dump)(\.\w+)?$|'
    r'/(swagger|swagger-ui|openapi|api-docs)(/|\.json|\.ya?ml|\.html|$)|/v[23]/api-docs|/actuator(/|$)|/phpinfo\.php|'
    r'/server-status$|/(phpmyadmin|adminer)(\.php)?(/|$)|/_profiler|/graphql$|/\.well-known/mcp|/mcp$|/(sse|messages)$)',
    re.I)
NUMBERED_SHELL = re.compile(r'/([a-z_\-]{1,8}?)(\d{1,4})\.(aspx|ashx|asmx|asp|php|jsp|jspx)$', re.I)
SHELL_STEMS = {'sh', 'shell', 'cmd', 'x', 'a', 'test', 'up', 'ws', 'c', 's', 'w', 'b', 'webshell', 'tmp', 't'}
BLOCK_STATUS = {403, 406, 429}

# --- parsing ----------------------------------------------------------------------------------------------
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+|-) ?(?P<target>[^" ]*)?[^"]*" (?P<status>\d{3}|-) \S+'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?(?: "(?P<xff>[^"]*)")?')
JSON_KEYS = {
    'ip': ('client_ip', 'clientIp', 'clientIP', 'clientIp_s', 'ClientIP', 'src_ip', 'source_ip', 'remote_addr', 'remoteAddr',
           'ip', 'c-ip', 'httpRequest.clientIp', 'httpRequest.remoteIp', 'client.ip', 'source.ip'),
    'xff': ('x_forwarded_for', 'http_x_forwarded_for', 'X-Forwarded-For', 'xff', 'httpRequest.xForwardedFor'),
    'ts': ('@timestamp', 'timestamp', 'time', 'TimeGenerated', 'datetime', 'date', 'EdgeStartTimestamp', 'ts'),
    'method': ('method', 'request_method', 'httpMethod', 'ClientRequestMethod', 'httpRequest.httpMethod', 'http.request.method'),
    'uri': ('uri', 'url', 'request_uri', 'requestUri', 'requestUri_s', 'path', 'ClientRequestURI', 'httpRequest.uri',
            'url.original', 'request'),
    'query': ('query', 'args', 'query_string', 'ClientRequestQuery', 'httpRequest.args', 'url.query'),
    'status': ('status', 'status_code', 'response_code', 'EdgeResponseStatus', 'OriginResponseStatus', 'http.response.status_code',
               'responseCodeSent', 'httpStatus'),
    'ua': ('user_agent', 'userAgent', 'http_user_agent', 'ClientRequestUserAgent', 'ua', 'user_agent.original', 'UserAgent'),
    'action': ('action', 'action_s', 'WAFAction', 'SecurityAction', 'terminatingRuleType', 'disposition', 'outcome'),
}
CSV_DANGEROUS = ('=', '+', '-', '@', '\t', '\r')


class Event(object):
    __slots__ = ('ts', 'ip', 'method', 'path', 'query', 'status', 'ua', 'blocked', 'src')

    def __init__(self, ts, ip, method, path, query, status, ua, blocked, src):
        self.ts, self.ip, self.method, self.path, self.query = ts, ip, method, path, query
        self.status, self.ua, self.blocked, self.src = status, ua, blocked, src


class FileStats(object):
    def __init__(self, path):
        self.path = path
        self.records = 0      # non-empty, non-comment lines
        self.parsed = 0
        self.rejected = 0
        self.formats = set()
        self.no_ts = 0
        self.no_ua = 0
        self.error = None


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def parse_ts(s):
    """Return a naive UTC datetime (seconds precision) or None."""
    if s is None:
        return None
    if isinstance(s, (int, float)):
        v = float(s)
        if v > 1e17:
            v /= 1e9          # nanoseconds (Cloudflare)
        elif v > 1e14:
            v /= 1e6
        elif v > 1e11:
            v /= 1e3
        try:
            return dt.datetime.fromtimestamp(v, dt.timezone.utc).replace(tzinfo=None, microsecond=0)
        except (OverflowError, ValueError, OSError):
            return None
    s = str(s).strip()
    try:
        t = dt.datetime.strptime(s, '%d/%b/%Y:%H:%M:%S %z')
        return t.astimezone(dt.timezone.utc).replace(tzinfo=None)
    except ValueError:
        pass
    m = re.match(r'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?$', s)
    if m:
        t = dt.datetime.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S')
        tz = m.group(4)
        if tz and tz != 'Z':
            sign = 1 if tz[0] == '+' else -1
            hh, mm = int(tz[1:3]), int(tz[-2:])
            t -= sign * dt.timedelta(hours=hh, minutes=mm)
        return t
    return None


def _get(obj, keys):
    for k in keys:
        cur = obj
        ok = True
        for part in ([k] if k in obj else k.split('.')):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur not in (None, ''):
            return cur
    return None


def split_target(target):
    if target is None:
        return '', ''
    target = str(target)
    m = re.match(r'^[a-z]+://[^/]+(/.*)?$', target, re.I)
    if m:
        target = m.group(1) or '/'
    if '?' in target:
        p, q = target.split('?', 1)
        return p, q
    return target, ''


def valid_ip(s):
    try:
        return str(ipaddress.ip_address(str(s).strip().strip('[]')))
    except ValueError:
        return None


def in_ranges(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def resolve_client(peer, xff, trusted):
    """Client IP: the peer address, unless the peer is a configured trusted proxy and an X-Forwarded-For value
    exists; then the right-most XFF address that is not itself a trusted proxy. Never trusts XFF otherwise."""
    peer_ip = valid_ip(peer) or str(peer)
    if not trusted or not xff or xff == '-' or not in_ranges(peer_ip, trusted):
        return peer_ip
    for hop in reversed([h.strip() for h in str(xff).split(',') if h.strip()]):
        ip = valid_ip(hop)
        if ip is None:
            break
        if not in_ranges(ip, trusted):
            return ip
    return peer_ip


def open_text(path):
    with open(path, 'rb') as fh:
        head = fh.read(2)
    if head == b'\x1f\x8b':
        return io.TextIOWrapper(gzip.open(path, 'rb'), encoding='utf-8', errors='replace')
    return open(path, 'r', encoding='utf-8', errors='replace')


def parse_file(path, trusted=None, stats=None):
    """Yield Events from one log file; format detected per line (IIS W3C header, JSON line, combined)."""
    st = stats or FileStats(path)
    fields = None
    with open_text(path) as fh:
        for line in fh:
            line = line.rstrip('\r\n')
            if not line.strip():
                continue
            if line.startswith('#'):
                if line.startswith('#Fields:'):
                    fields = line[8:].split()
                continue
            st.records += 1
            ev, fmt = None, None
            if line[0] == '{':
                try:
                    ev = _from_json(json.loads(line), path, trusted)
                except ValueError:
                    ev = None
                fmt = 'json'
            else:
                if fields:
                    ev = _from_w3c(line.split(' '), fields, path, trusted)
                    fmt = 'iis-w3c'
                if ev is None:
                    m = COMBINED.match(line)
                    if m:
                        p, q = split_target(m.group('target'))
                        code = _int(m.group('status'))
                        ev = Event(parse_ts(m.group('ts')), resolve_client(m.group('ip'), m.group('xff'), trusted),
                                   m.group('method'), p, q, code, m.group('ua') or '', code in BLOCK_STATUS, path)
                        fmt = 'combined'
            if ev is None:
                st.rejected += 1
                continue
            st.parsed += 1
            st.formats.add(fmt)
            if ev.ts is None:
                st.no_ts += 1
            if not ev.ua:
                st.no_ua += 1
            yield ev


def _from_w3c(parts, fields, path, trusted):
    if len(parts) != len(fields):
        return None
    r = dict(zip(fields, parts))
    peer = r.get('c-ip')
    if not peer:
        return None
    xff = r.get('X-Forwarded-For') or r.get('cs(X-Forwarded-For)')
    ts = parse_ts('%s %s' % (r.get('date', ''), r.get('time', ''))) if 'date' in r else None
    q = r.get('cs-uri-query', '-')
    ua = r.get('cs(User-Agent)', '-').replace('+', ' ')
    code = _int(r.get('sc-status'))
    return Event(ts, resolve_client(peer, xff, trusted), r.get('cs-method', ''), r.get('cs-uri-stem', ''), '' if q == '-' else q,
                 code, '' if ua == '-' else ua, code in BLOCK_STATUS, path)


def _from_json(obj, path, trusted):
    if not isinstance(obj, dict):
        return None
    ip = _get(obj, JSON_KEYS['ip'])
    uri = _get(obj, JSON_KEYS['uri'])
    if ip is None or uri is None:
        return None
    uri = str(uri)
    m = re.match(r'^([A-Z]+) (\S+)( HTTP/[\d.]+)?$', uri)   # "request": "GET /x HTTP/1.1"
    method = _get(obj, JSON_KEYS['method'])
    if m:
        method, uri = method or m.group(1), m.group(2)
    p, q = split_target(uri)
    q2 = _get(obj, JSON_KEYS['query'])
    if q2 and not q:
        q = str(q2).lstrip('?')
    code = _int(_get(obj, JSON_KEYS['status']))
    action = str(_get(obj, JSON_KEYS['action']) or '').lower()
    blocked = code in BLOCK_STATUS or any(w in action for w in ('block', 'deny', 'drop', 'challenge', 'reject'))
    client = resolve_client(str(ip).split(',')[0].strip(), _get(obj, JSON_KEYS['xff']), trusted)
    return Event(parse_ts(_get(obj, JSON_KEYS['ts'])), client, str(method or ''), p, q, code,
                 str(_get(obj, JSON_KEYS['ua']) or ''), blocked, path)


LOG_NAME = re.compile(r'(\.(log|txt|json|jsonl|ndjson|gz)$|\.log\.\d+$|^(access|error|u_ex|waf|ssl_access|other_vhosts))', re.I)


def iter_files(paths, skipped):
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in sorted(files):
                    full = os.path.join(root, f)
                    if LOG_NAME.search(f):
                        yield full
                    else:
                        skipped.append({'file': full, 'reason': 'name does not look like a log file'})
        elif os.path.isfile(p):
            yield p
        else:
            skipped.append({'file': p, 'reason': 'not found'})


# --- analysis ---------------------------------------------------------------------------------------------
def classify(ev):
    text = unquote_plus(unquote_plus(ev.path + ('?' + ev.query if ev.query else '')))
    return [name for name, rx in PAYLOADS.items() if rx.search(text)]


def _ok(code):
    return code is not None and 200 <= code < 400


class Hunter(object):
    def __init__(self, burst_per_min=120, paths_per_10min=200, block_threshold=20, since=None, exclude=None):
        self.burst, self.sweep, self.blockth = burst_per_min, paths_per_10min, block_threshold
        self.since, self.exclude = since, exclude or []
        self.lines = 0
        self.first = self.last = None
        self.ips = defaultdict(lambda: {
            'reqs': 0, 'blocks': 0, 'first': None, 'last': None, 'uas': defaultdict(int), 'reasons': {},
            'per_min': defaultdict(int), 'paths10': defaultdict(set), 'blocks10': defaultdict(int),
            'attacks': defaultdict(int), 'attack_ok': [], 'sensitive': set(), 'shells': defaultdict(set), 'samples': []})

    def add(self, ev):
        if self.since and ev.ts and ev.ts < self.since:
            return
        if self.exclude and in_ranges(ev.ip, self.exclude):
            return
        self.lines += 1
        s = self.ips[ev.ip]
        s['reqs'] += 1
        if ev.ts:
            self.first = ev.ts if self.first is None or ev.ts < self.first else self.first
            self.last = ev.ts if self.last is None or ev.ts > self.last else self.last
            s['first'] = ev.ts if s['first'] is None or ev.ts < s['first'] else s['first']
            s['last'] = ev.ts if s['last'] is None or ev.ts > s['last'] else s['last']
            minute = ev.ts.replace(second=0, microsecond=0)
            s['per_min'][minute] += 1
            win = minute - dt.timedelta(minutes=minute.minute % 10)
            s['paths10'][win].add(ev.path.lower())
            if ev.blocked:
                s['blocks10'][win] += 1
        if ev.blocked:
            s['blocks'] += 1
        if ev.ua:
            s['uas'][ev.ua[:200]] += 1
        ua = ev.ua or ''
        for rx, why in KNOWN_AGENT_UA:
            if rx.search(ua):
                self._reason(s, HIGH, 'known_agent_ua', '%s: %s' % (why, ua[:120]), ev)
        for rx, why in SPOOF_UA:
            if rx.search(ua):
                self._reason(s, REVIEW, 'spoof_word_ua', '%s: %s' % (why, ua[:120]), ev)
        for rx, why in SCANNER_UA:
            if rx.search(ua):
                self._reason(s, REVIEW, 'scanner_ua', 'scanner tool user agent (%s); may be an approved scan' % why, ev)
        if ev.ip in KNOWN_IPS:
            self._reason(s, HIGH, 'known_ip', KNOWN_IPS[ev.ip] + '; validate current ownership before acting', ev)
        kinds = classify(ev)
        for k in kinds:
            s['attacks'][k] += 1
        if kinds and _ok(ev.status) and not ev.blocked:
            s['attack_ok'].append((ev.ts, kinds, ev))
        if SENSITIVE_PATH.search(ev.path):
            s['sensitive'].add(ev.path[:120])
        m = NUMBERED_SHELL.search(ev.path)
        if m and m.group(1).lower() in SHELL_STEMS:
            s['shells'][(m.group(1).lower(), m.group(3).lower())].add(int(m.group(2)))

    def _reason(self, s, level, key, text, ev=None):
        if key not in s['reasons'] or (level == HIGH and s['reasons'][key][0] != HIGH):
            s['reasons'][key] = (level, text)
            if ev is not None and len(s['samples']) < 5:
                s['samples'].append(sample(ev))

    def finish(self):
        out = []
        for ip, s in self.ips.items():
            peak = max(s['per_min'].values()) if s['per_min'] else 0
            if peak >= self.burst:
                self._reason(s, REVIEW, 'burst', 'request burst: %d requests in one minute (automation; not proof of AI or malice)' % peak)
            sweep = max((len(v) for v in s['paths10'].values()), default=0)
            if sweep >= self.sweep:
                self._reason(s, REVIEW, 'path_sweep', 'path sweep: %d distinct paths in 10 minutes' % sweep)
            att = sum(s['attacks'].values())
            if att >= 5:
                self._reason(s, REVIEW, 'attack_payloads', 'attack-like payloads: ' +
                             ', '.join('%s %d' % kv for kv in sorted(s['attacks'].items())))
            if s['attacks'].get('ssrf_metadata'):
                self._reason(s, REVIEW, 'ssrf_metadata', 'cloud metadata / identity endpoint in request (%d)' % s['attacks']['ssrf_metadata'])
            if len(s['sensitive']) >= 3:
                self._reason(s, REVIEW, 'secret_probes', 'probes for secrets / consoles: ' + ', '.join(sorted(s['sensitive'])[:6]))
            for (stem, ext), nums in s['shells'].items():
                if len(nums) >= 2:
                    self._reason(s, REVIEW, 'numbered_scripts', 'numbered script names %s<n>.%s: %s' %
                                 (stem, ext, ', '.join(str(n) for n in sorted(nums)[:8])))
            hot = sorted(w for w, n in s['blocks10'].items() if n >= self.blockth)
            if hot and s['attack_ok']:
                for ts, kinds, ev in s['attack_ok']:
                    if ts is None:
                        continue
                    if any(w <= ts <= w + dt.timedelta(minutes=40) for w in hot):
                        self._reason(s, HIGH, 'probe_then_allowed',
                                     'probing then allowed attack-like request: %d+ blocked responses in 10 min, then %s %s '
                                     'returned %s (%s). Possible bypass, unverified: check the origin and application outcome' %
                                     (self.blockth, ev.method, ev.path[:80], ev.status, '/'.join(kinds)), ev)
                        break
            elif s['attack_ok'] and s['blocks'] >= self.blockth and not any(t for t, _k, _e in s['attack_ok']):
                self._reason(s, REVIEW, 'probe_then_allowed', 'many blocked responses and an allowed attack-like request (no timestamps)')
            if not s['reasons']:
                continue
            libs = [u for u in s['uas'] if GENERIC_CLIENT_UA.search(u)]
            level = HIGH if any(v[0] == HIGH for v in s['reasons'].values()) else REVIEW
            out.append({
                'ip': ip, 'level': level, 'requests': s['reqs'], 'blocked_responses': s['blocks'],
                'first_seen': iso(s['first']), 'last_seen': iso(s['last']),
                'reasons': [{'level': v[0], 'check': k, 'detail': v[1]} for k, v in sorted(s['reasons'].items(), key=lambda kv: (kv[1][0] != HIGH, kv[0]))],
                'user_agents': [u for u, _n in sorted(s['uas'].items(), key=lambda kv: -kv[1])[:5]],
                'generic_clients': libs[:3],
                'samples': s['samples'][:5],
            })
        out.sort(key=lambda r: (r['level'] != HIGH, -len(r['reasons']), -r['requests']))
        return out


def iso(t):
    return t.isoformat() + 'Z' if t else None


SECRET_Q = re.compile(r'(?i)((?:token|key|secret|password|passwd|pwd|pass|auth|sig|session|sid|code|otp|pin|card|cvv)[^=&]*=)[^&]+')


def sample(ev):
    q = SECRET_Q.sub(r'\1<redacted>', ev.query)[:160] if ev.query else ''
    return {'time': iso(ev.ts), 'method': ev.method, 'path': ev.path[:160],
            'query': q, 'status': ev.status, 'user_agent': (ev.ua or '')[:160], 'file': os.path.basename(ev.src)}


def csv_safe(v):
    s = '' if v is None else str(v)
    return "'" + s if s.startswith(CSV_DANGEROUS) else s


# --- main -------------------------------------------------------------------------------------------------
def run(argv=None):
    ap = argparse.ArgumentParser(description='Hunt for automated / agentic-tool attack patterns in web and WAF logs (%s). '
                                             'Reads logs only; writes files only with --out-dir.' % ADVISORY)
    ap.add_argument('paths', nargs='+', help='log files or folders (IIS W3C, NGINX/Apache combined, JSON lines; .gz ok)')
    ap.add_argument('--json', action='store_true', help='print JSON instead of the readable report')
    ap.add_argument('--out-dir', help='write report.json and findings.csv to this folder (created if missing)')
    ap.add_argument('--since', help='ignore records before this date (YYYY-MM-DD, UTC)')
    ap.add_argument('--exclude', action='append', default=[], help='IP or CIDR of your own approved scanners / monitors (repeatable)')
    ap.add_argument('--trusted-proxy', action='append', default=[],
                    help='IP or CIDR of your own load balancer / CDN; only then is X-Forwarded-For used (repeatable)')
    ap.add_argument('--burst-per-min', type=int, default=120)
    ap.add_argument('--paths-per-10min', type=int, default=200)
    ap.add_argument('--block-threshold', type=int, default=20)
    ap.add_argument('--max-reject-ratio', type=float, default=0.2,
                    help='mark the analysis incomplete if more than this share of a file\'s lines cannot be parsed (default 0.2)')
    ap.add_argument('--version', action='version', version='%(prog)s ' + VERSION)
    a = ap.parse_args(argv)
    since = dt.datetime.strptime(a.since, '%Y-%m-%d') if a.since else None

    def nets(values, flag):
        out = []
        for e in values:
            try:
                out.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                ap.error('bad %s value: %s' % (flag, e))
        return out
    exclude, trusted = nets(a.exclude, '--exclude'), nets(a.trusted_proxy, '--trusted-proxy')

    h = Hunter(a.burst_per_min, a.paths_per_10min, a.block_threshold, since, exclude)
    skipped, files = [], []
    for f in iter_files(a.paths, skipped):
        st = FileStats(f)
        files.append(st)
        try:
            for ev in parse_file(f, trusted, st):
                h.add(ev)
        except (OSError, EOFError, UnicodeError, zlib.error) as ex:
            st.error = '%s: %s' % (type(ex).__name__, ex)
    findings = h.finish()

    records = sum(s.records for s in files)
    parsed = sum(s.parsed for s in files)
    rejected = sum(s.rejected for s in files)
    problems = []
    for s in files:
        if s.error:
            problems.append('%s: read error (%s)' % (s.path, s.error))
        elif s.records and s.rejected / float(s.records) > a.max_reject_ratio:
            problems.append('%s: %d of %d lines not parsed' % (s.path, s.rejected, s.records))
        elif s.records == 0:
            problems.append('%s: no log records' % s.path)
        if s.parsed and s.no_ts == s.parsed:
            problems.append('%s: no timestamps parsed; burst, sweep and probe-then-allowed checks could not run' % s.path)
    for sk in skipped:
        problems.append('%s: skipped (%s)' % (sk['file'], sk['reason']))
    complete = parsed > 0 and not problems

    completeness = 'COMPLETE' if complete else 'INCOMPLETE'
    if parsed == 0 or h.lines == 0:
        code, verdict = 4, 'NOT ANALYSED: no records were parsed (or all were filtered out by --since / --exclude)'
    elif any(r['level'] == HIGH for r in findings):
        code, verdict = 3, 'HIGH-PRIORITY findings: analyst review needed promptly (not by itself proof of AI use, bypass or compromise)'
    elif findings:
        code, verdict = 2, 'REVIEW-level findings: analyst review needed'
    elif not complete:
        code, verdict = 5, 'INCOMPLETE: no configured pattern matched, but parts of the input could not be analysed (see coverage)'
    else:
        code, verdict = 0, 'No configured pattern matched the parsed records (this does not show the environment is clean)'

    if code in (2, 3) and not complete:
        verdict += ' [INCOMPLETE ANALYSIS: see coverage; findings may be only part of what the logs contain]'
    report = {
        'tool': 'AI-Agent-WebLog-Hunt', 'version': VERSION, 'advisory': ADVISORY,
        'generated': iso(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)),
        'completeness': completeness, 'complete': complete, 'verdict': verdict, 'exit_code': code,
        'coverage': {
            'files_discovered': len(files) + len(skipped), 'files_read': sum(1 for s in files if not s.error),
            'files_with_errors': sum(1 for s in files if s.error), 'files_skipped': len(skipped),
            'records_total': records, 'records_parsed': parsed, 'records_rejected': rejected,
            'records_analysed': h.lines,
            'formats': sorted(set(f for s in files for f in s.formats)),
            'time_covered_utc': [iso(h.first), iso(h.last)],
            'records_without_timestamp': sum(s.no_ts for s in files),
            'records_without_user_agent': sum(s.no_ua for s in files),
            'per_file': [{'file': s.path, 'records': s.records, 'parsed': s.parsed, 'rejected': s.rejected,
                          'formats': sorted(s.formats), 'error': s.error} for s in files],
            'problems': problems,
        },
        'clients_seen': len(h.ips),
        'findings': findings,
        'notes': ['Findings are leads, not verdicts: confirm with origin, application, identity and endpoint evidence.',
                  'HTTP 403/406/429 may come from the application rather than a WAF; a 2xx may still be an error page.'],
    }
    if a.out_dir:
        os.makedirs(a.out_dir, exist_ok=True)
        with open(os.path.join(a.out_dir, 'report.json'), 'w', encoding='utf-8') as fh:
            json.dump(report, fh, indent=2)
        with open(os.path.join(a.out_dir, 'findings.csv'), 'w', encoding='utf-8', newline='') as fh:
            w = csv.writer(fh)
            w.writerow(['ip', 'level', 'check', 'detail', 'requests', 'blocked_responses', 'first_seen', 'last_seen'])
            for r in findings:
                for x in r['reasons']:
                    w.writerow([csv_safe(v) for v in (r['ip'], x['level'], x['check'], x['detail'], r['requests'],
                                                      r['blocked_responses'], r['first_seen'], r['last_seen'])])
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return code


def print_report(r):
    c = r['coverage']
    print('AI-Agent-WebLog-Hunt %s  (%s)' % (r['version'], r['advisory']))
    print('Files: %d read, %d with errors, %d skipped   Records: %d parsed of %d (%d rejected)   Clients: %d' % (
        c['files_read'], c['files_with_errors'], c['files_skipped'], c['records_parsed'], c['records_total'],
        c['records_rejected'], r['clients_seen']))
    print('Time covered (UTC): %s .. %s   Formats: %s' % (c['time_covered_utc'][0] or '?', c['time_covered_utc'][1] or '?',
                                                        ', '.join(c['formats']) or '-'))
    for p in c['problems'][:20]:
        print('  coverage problem: %s' % p)
    print('COMPLETENESS: %s' % r['completeness'] + ('' if r['complete'] else '   <-- review coverage problems above before drawing conclusions'))
    print('Verdict: %s' % r['verdict'])
    for f in r['findings'][:50]:
        print('')
        print('[%s] %s  requests=%d blocked=%d  %s .. %s' % (f['level'].upper(), f['ip'], f['requests'], f['blocked_responses'],
                                                              f['first_seen'] or '?', f['last_seen'] or '?'))
        for x in f['reasons']:
            print('   - (%s) %s' % (x['level'], x['detail']))
        for s in f['samples'][:3]:
            print('     e.g. %s %s%s -> %s  UA=%s' % (s['method'], s['path'], ('?' + s['query']) if s['query'] else '', s['status'], s['user_agent']))
    if len(r['findings']) > 50:
        print('\n... %d more clients; use --json or --out-dir for the full list' % (len(r['findings']) - 50))
    print('\nCompleteness: %s. Exit code %d (severity only; it does not show completeness). Findings are leads for an analyst; they do not by themselves show AI use, a WAF bypass or a '
          'compromise. No findings means only that no configured pattern matched the parsed records.' % (r['completeness'], r['exit_code']))


if __name__ == '__main__':
    sys.exit(run())
