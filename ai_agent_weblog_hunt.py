#!/usr/bin/env python3
"""AI-Agent-WebLog-Hunt: read-only hunt for AI-agent (agentic) attack traffic in web server and WAF logs.

Companion to Vairav advisory VTS-SA-2026-1214-AIAGENTIC ("AI-driven and agentic cyber attacks").

Reads IIS W3C logs, NGINX / Apache combined logs and JSON-lines WAF / CDN exports (plain or .gz) and looks for:
  * known agentic-tool user agents and infrastructure (ARTEX and forks, FBI-listed spoofing words)
  * scanner tools that agents drive (sqlmap, nuclei, katana, hydra, ffuf, nmap)
  * machine-pace bursts and wide path sweeps per client
  * block-then-bypass: many WAF blocks (403/406/429) then a successful attack-like request
  * attack payload classes (SQLi, XSS, traversal, command injection, SSRF to cloud metadata, Log4j)
  * probes for secrets and consoles (.env, .git, web.config, backups, API docs, actuator)
  * numbered short-lived web shells (sh1.aspx, sh2.aspx ...)

The script only reads the files you give it. It changes nothing, makes no network connections and needs
only the Python 3.8+ standard library.

Exit codes: 0 nothing found, 2 suspicious, 3 known agentic indicators or block-then-bypass, 4 no lines parsed.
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
from collections import defaultdict
from urllib.parse import unquote_plus

VERSION = '1.0.0'
ADVISORY = 'VTS-SA-2026-1214-AIAGENTIC'

# --- indicators (sources in README) -----------------------------------------------------------------------
KNOWN_AGENT_UA = [  # critical: published agentic-tool user agents
    (re.compile(r'artex', re.I), 'ARTEX user agent (Microsoft, FBI, ReversingLabs)'),
    (re.compile(r'^norma/', re.I), 'ARTEX norma/ web-fetch user agent (Microsoft)'),
    (re.compile(r'spa-api-recon', re.I), 'AntiFox (ARTEX derivative) user agent (ReversingLabs)'),
]
SPOOF_UA = [  # suspicious: FBI says agentic tools spoof UAs with these words
    (re.compile(r'security[-_ ]?scan', re.I), 'user agent claims "security-scan" (FBI spoofing pattern)'),
    (re.compile(r'\bauthori[sz]ed\b', re.I), 'user agent claims "authorized" (FBI spoofing pattern)'),
]
SCANNER_UA = [  # suspicious: tools agents drive (Trellix); legitimate scanners use them too
    (re.compile(r'sqlmap', re.I), 'sqlmap'),
    (re.compile(r'nuclei', re.I), 'Nuclei'),
    (re.compile(r'katana', re.I), 'Katana'),
    (re.compile(r'hydra', re.I), 'Hydra'),
    (re.compile(r'\bffuf\b|fuzz faster', re.I), 'ffuf'),
    (re.compile(r'nmap', re.I), 'Nmap'),
]
GENERIC_CLIENT_UA = re.compile(r'^(python-requests|go-http-client|curl|wget|python-urllib|aiohttp|httpx|okhttp|java/)', re.I)
KNOWN_IPS = {
    '179.43.140.215': 'ARTEX panel, TLS CN=artex-panel (eSentire)',
    '179.43.175.22': 'FleetAgent C2 deployed by the ARTEX panel (eSentire)',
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
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
JSON_KEYS = {
    'ip': ('client_ip', 'clientIp', 'clientIP', 'clientIp_s', 'ClientIP', 'src_ip', 'source_ip', 'remote_addr', 'remoteAddr',
           'ip', 'c-ip', 'httpRequest.clientIp', 'httpRequest.remoteIp', 'client.ip', 'source.ip'),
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


class Event(object):
    __slots__ = ('ts', 'ip', 'method', 'path', 'query', 'status', 'ua', 'blocked', 'src')

    def __init__(self, ts, ip, method, path, query, status, ua, blocked, src):
        self.ts, self.ip, self.method, self.path, self.query = ts, ip, method, path, query
        self.status, self.ua, self.blocked, self.src = status, ua, blocked, src


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def parse_ts(s):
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
    for fmt in ('%d/%b/%Y:%H:%M:%S %z', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M:%S.%f'):
        try:
            t = dt.datetime.strptime(s if '%z' in fmt else s[:26].rstrip('Z'), fmt)
            if t.tzinfo is not None:
                t = t.astimezone(dt.timezone.utc).replace(tzinfo=None)
            return t.replace(microsecond=0)
        except ValueError:
            pass
    m = re.match(r'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?', s)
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


def open_text(path):
    with open(path, 'rb') as fh:
        head = fh.read(2)
    if head == b'\x1f\x8b':
        return io.TextIOWrapper(gzip.open(path, 'rb'), encoding='utf-8', errors='replace')
    return open(path, 'r', encoding='utf-8', errors='replace')


def parse_file(path):
    """Yield Events from one log file; format detected per line (IIS W3C header, JSON line, combined)."""
    fields = None
    with open_text(path) as fh:
        for line in fh:
            line = line.rstrip('\r\n')
            if not line:
                continue
            if line.startswith('#'):
                if line.startswith('#Fields:'):
                    fields = line[8:].split()
                continue
            if line[0] == '{':
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                ev = _from_json(obj, path)
                if ev:
                    yield ev
                continue
            if fields:
                ev = _from_w3c(line.split(' '), fields, path)
                if ev:
                    yield ev
                    continue
            m = COMBINED.match(line)
            if m:
                p, q = split_target(m.group('target'))
                st = _int(m.group('status'))
                yield Event(parse_ts(m.group('ts')), m.group('ip'), m.group('method'), p, q, st,
                            m.group('ua') or '', st in BLOCK_STATUS, path)


def _from_w3c(parts, fields, path):
    if len(parts) != len(fields):
        return None
    r = dict(zip(fields, parts))
    ip = r.get('c-ip') or r.get('X-Forwarded-For')
    if not ip:
        return None
    ts = parse_ts('%s %s' % (r.get('date', ''), r.get('time', ''))) if 'date' in r else None
    q = r.get('cs-uri-query', '-')
    ua = r.get('cs(User-Agent)', '-').replace('+', ' ')
    st = _int(r.get('sc-status'))
    return Event(ts, ip, r.get('cs-method', ''), r.get('cs-uri-stem', ''), '' if q == '-' else q, st,
                 '' if ua == '-' else ua, st in BLOCK_STATUS, path)


def _from_json(obj, path):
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
    st = _int(_get(obj, JSON_KEYS['status']))
    action = str(_get(obj, JSON_KEYS['action']) or '').lower()
    blocked = st in BLOCK_STATUS or any(w in action for w in ('block', 'deny', 'drop', 'challenge', 'reject'))
    return Event(parse_ts(_get(obj, JSON_KEYS['ts'])), str(ip).split(',')[0].strip(), str(method or ''), p, q, st,
                 str(_get(obj, JSON_KEYS['ua']) or ''), blocked, path)


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in sorted(files):
                    if re.search(r'\.(log|txt|json|jsonl|ndjson|gz|\d+)$', f, re.I) or f.startswith(('access', 'error', 'u_ex', 'waf')):
                        yield os.path.join(root, f)
        elif os.path.isfile(p):
            yield p
        else:
            sys.stderr.write('warning: not found: %s\n' % p)


# --- analysis ---------------------------------------------------------------------------------------------
def classify(ev):
    text = unquote_plus(unquote_plus(ev.path + ('?' + ev.query if ev.query else '')))
    return [name for name, rx in PAYLOADS.items() if rx.search(text)]


def _ok(st):
    return st is not None and 200 <= st < 400


def in_ranges(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


class Hunter(object):
    def __init__(self, burst_per_min=120, paths_per_10min=200, block_threshold=20, since=None, exclude=None):
        self.burst, self.sweep, self.blockth = burst_per_min, paths_per_10min, block_threshold
        self.since, self.exclude = since, exclude or []
        self.lines = 0
        self.files = 0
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
                self._reason(s, 'critical', 'known_agent_ua', '%s: %s' % (why, ua[:120]), ev)
        for rx, why in SPOOF_UA:
            if rx.search(ua):
                self._reason(s, 'suspicious', 'spoof_ua', '%s: %s' % (why, ua[:120]), ev)
        for rx, why in SCANNER_UA:
            if rx.search(ua):
                self._reason(s, 'suspicious', 'scanner_ua', 'scanner tool user agent (%s)' % why, ev)
        if ev.ip in KNOWN_IPS:
            self._reason(s, 'critical', 'known_ip', KNOWN_IPS[ev.ip], ev)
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
        if key not in s['reasons'] or (level == 'critical' and s['reasons'][key][0] != 'critical'):
            s['reasons'][key] = (level, text)
            if ev is not None and len(s['samples']) < 5:
                s['samples'].append(sample(ev))

    def finish(self):
        out = []
        for ip, s in self.ips.items():
            # machine pace
            peak = max(s['per_min'].values()) if s['per_min'] else 0
            if peak >= self.burst:
                self._reason(s, 'suspicious', 'machine_pace', 'machine-pace burst: %d requests in one minute' % peak)
            sweep = max((len(v) for v in s['paths10'].values()), default=0)
            if sweep >= self.sweep:
                self._reason(s, 'suspicious', 'path_sweep', 'path sweep: %d distinct paths in 10 minutes' % sweep)
            # payload attempts
            att = sum(s['attacks'].values())
            if att >= 5:
                self._reason(s, 'suspicious', 'attack_payloads', 'attack payloads: ' +
                             ', '.join('%s %d' % kv for kv in sorted(s['attacks'].items())))
            if s['attacks'].get('ssrf_metadata'):
                self._reason(s, 'suspicious', 'ssrf_metadata', 'cloud metadata / identity endpoint in request (%d)' % s['attacks']['ssrf_metadata'])
            if len(s['sensitive']) >= 3:
                self._reason(s, 'suspicious', 'secret_probes', 'probes for secrets / consoles: ' + ', '.join(sorted(s['sensitive'])[:6]))
            for (stem, ext), nums in s['shells'].items():
                if len(nums) >= 2:
                    self._reason(s, 'suspicious', 'numbered_shells', 'numbered script names %s<n>.%s: %s' %
                                 (stem, ext, ', '.join(str(n) for n in sorted(nums)[:8])))
            # block-then-bypass
            hot = sorted(w for w, n in s['blocks10'].items() if n >= self.blockth)
            if hot and s['attack_ok']:
                for ts, kinds, ev in s['attack_ok']:
                    if ts is None:
                        continue
                    if any(w <= ts <= w + dt.timedelta(minutes=40) for w in hot):
                        self._reason(s, 'critical', 'block_then_bypass',
                                     'block-then-bypass: %d+ blocks in 10 min, then %s %s returned %s (%s)' %
                                     (self.blockth, ev.method, ev.path[:80], ev.status, '/'.join(kinds)), ev)
                        break
            elif s['attack_ok'] and s['blocks'] >= self.blockth and not any(t for t, _k, _e in s['attack_ok']):
                self._reason(s, 'suspicious', 'block_then_bypass', 'many blocks and a successful attack-like request (no timestamps)')
            if not s['reasons']:
                continue
            # generic client libraries only add weight when something else fired
            libs = [u for u in s['uas'] if GENERIC_CLIENT_UA.search(u)]
            level = 'critical' if any(v[0] == 'critical' for v in s['reasons'].values()) else 'suspicious'
            out.append({
                'ip': ip, 'level': level, 'requests': s['reqs'], 'blocked': s['blocks'],
                'first_seen': s['first'].isoformat() + 'Z' if s['first'] else None,
                'last_seen': s['last'].isoformat() + 'Z' if s['last'] else None,
                'reasons': [{'level': v[0], 'check': k, 'detail': v[1]} for k, v in sorted(s['reasons'].items(), key=lambda kv: (kv[1][0] != 'critical', kv[0]))],
                'user_agents': [u for u, _n in sorted(s['uas'].items(), key=lambda kv: -kv[1])[:5]],
                'generic_clients': libs[:3],
                'samples': s['samples'][:5],
            })
        out.sort(key=lambda r: (r['level'] != 'critical', -len(r['reasons']), -r['requests']))
        return out


def sample(ev):
    q = ev.query
    if q:
        # never echo token-like values from query strings
        q = re.sub(r'(?i)((?:token|key|secret|password|pwd|pass|auth|sig|session|code)[^=&]*=)[^&]{4,}', r'\1<redacted>', q)[:160]
    return {'time': ev.ts.isoformat() + 'Z' if ev.ts else None, 'method': ev.method, 'path': ev.path[:160],
            'query': q, 'status': ev.status, 'user_agent': (ev.ua or '')[:160], 'file': os.path.basename(ev.src)}


# --- main -------------------------------------------------------------------------------------------------
def run(argv=None):
    ap = argparse.ArgumentParser(description='Read-only hunt for AI-agent attack traffic in web and WAF logs (%s).' % ADVISORY)
    ap.add_argument('paths', nargs='+', help='log files or folders (IIS W3C, NGINX/Apache combined, JSON lines; .gz ok)')
    ap.add_argument('--json', action='store_true', help='print JSON instead of the readable report')
    ap.add_argument('--out-dir', help='also write report.json and findings.csv here')
    ap.add_argument('--since', help='ignore lines before this date (YYYY-MM-DD, UTC)')
    ap.add_argument('--exclude', action='append', default=[], help='IP or CIDR of your own authorised scanners (repeatable)')
    ap.add_argument('--burst-per-min', type=int, default=120)
    ap.add_argument('--paths-per-10min', type=int, default=200)
    ap.add_argument('--block-threshold', type=int, default=20)
    ap.add_argument('--version', action='version', version='%(prog)s ' + VERSION)
    a = ap.parse_args(argv)
    since = dt.datetime.strptime(a.since, '%Y-%m-%d') if a.since else None
    nets = []
    for e in a.exclude:
        try:
            nets.append(ipaddress.ip_network(e, strict=False))
        except ValueError:
            ap.error('bad --exclude value: %s' % e)
    h = Hunter(a.burst_per_min, a.paths_per_10min, a.block_threshold, since, nets)
    errors = []
    for f in iter_files(a.paths):
        h.files += 1
        try:
            for ev in parse_file(f):
                h.add(ev)
        except (OSError, EOFError, gzip.BadGzipFile if hasattr(gzip, 'BadGzipFile') else OSError) as ex:
            errors.append('%s: %s' % (f, ex))
    findings = h.finish()
    if h.lines == 0:
        code, verdict = 4, 'UNDETERMINED: no log lines could be parsed'
    elif any(r['level'] == 'critical' for r in findings):
        code, verdict = 3, 'AGENTIC INDICATORS FOUND: investigate now'
    elif findings:
        code, verdict = 2, 'SUSPICIOUS activity found: review'
    else:
        code, verdict = 0, 'No AI-agent indicators found in the logs read'
    report = {'tool': 'AI-Agent-WebLog-Hunt', 'version': VERSION, 'advisory': ADVISORY,
              'generated': dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0).isoformat() + 'Z',
              'files_read': h.files, 'lines_parsed': h.lines, 'clients_seen': len(h.ips),
              'verdict': verdict, 'exit_code': code, 'errors': errors, 'findings': findings}
    if a.out_dir:
        os.makedirs(a.out_dir, exist_ok=True)
        with open(os.path.join(a.out_dir, 'report.json'), 'w', encoding='utf-8') as fh:
            json.dump(report, fh, indent=2)
        with open(os.path.join(a.out_dir, 'findings.csv'), 'w', encoding='utf-8', newline='') as fh:
            w = csv.writer(fh)
            w.writerow(['ip', 'level', 'check', 'detail', 'requests', 'blocked', 'first_seen', 'last_seen'])
            for r in findings:
                for x in r['reasons']:
                    w.writerow([r['ip'], x['level'], x['check'], x['detail'], r['requests'], r['blocked'], r['first_seen'], r['last_seen']])
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return code


def print_report(r):
    print('AI-Agent-WebLog-Hunt %s  (%s)' % (r['version'], r['advisory']))
    print('Files read: %d   Lines parsed: %d   Clients: %d' % (r['files_read'], r['lines_parsed'], r['clients_seen']))
    print('Verdict: %s' % r['verdict'])
    for e in r['errors']:
        print('  read error: %s' % e)
    for f in r['findings'][:50]:
        print('')
        print('[%s] %s  requests=%d blocked=%d  %s .. %s' % (f['level'].upper(), f['ip'], f['requests'], f['blocked'],
                                                              f['first_seen'] or '?', f['last_seen'] or '?'))
        for x in f['reasons']:
            print('   - (%s) %s' % (x['level'], x['detail']))
        for s in f['samples'][:3]:
            print('     e.g. %s %s%s -> %s  UA=%s' % (s['method'], s['path'], ('?' + s['query']) if s['query'] else '', s['status'], s['user_agent']))
    if len(r['findings']) > 50:
        print('\n... %d more clients; use --json or --out-dir for the full list' % (len(r['findings']) - 50))
    print('\nExit code %d. This script only reads logs; a clean result does not prove that no AI-driven activity took place.' % r['exit_code'])


if __name__ == '__main__':
    sys.exit(run())
