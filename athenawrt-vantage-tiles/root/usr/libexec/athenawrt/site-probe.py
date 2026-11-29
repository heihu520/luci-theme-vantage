#!/usr/bin/python3
"""Exact CONNECT route attribution plus a separate, verified HTTPS HEAD measurement.
No policy changes, arbitrary URLs, DNS overrides, redirects, or proxy credentials on argv.
"""
import base64
import datetime
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

TARGETS = {
    'baidu': 'www.baidu.com', 'music': 'music.163.com',
    'bilibili': 'www.bilibili.com', 'wechat': 'weixin.qq.com',
    'github': 'github.com', 'youtube': 'www.youtube.com', 'google': 'www.google.com',
    'openai': 'chatgpt.com', 'claude': 'claude.ai', 'telegram': 'web.telegram.org',
    'steam': 'store.steampowered.com', 'netflix': 'www.netflix.com',
    'twitter': 'x.com', 'discord': 'discord.com', 'apple': 'www.apple.com', 'bybit': 'www.bybit.com',
}
MAX_BODY = 2 * 1024 * 1024
TIMEOUT = 4


def controller(path, port, secret):
    if path not in ('/configs', '/connections', '/proxies') or not 1 <= int(port) <= 65535:
        raise ValueError('controller_request')
    if any(ord(c) < 32 or ord(c) == 127 for c in secret):
        raise ValueError('controller_secret')
    # curl config on stdin keeps the bearer token out of argv and logs.
    escaped = secret.replace('\\', '\\\\').replace('"', '\\"')
    config = 'header = "Authorization: Bearer %s"\n' % escaped if secret else ''
    response = subprocess.run(['curl', '--silent', '--fail', '--noproxy', '*',
                               '--max-time', str(TIMEOUT), '--config', '-',
                               'http://127.0.0.1:%d%s' % (int(port), path)],
                              input=config.encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=TIMEOUT + 1)
    if response.returncode or len(response.stdout) > MAX_BODY:
        raise ValueError('controller_response')
    return json.loads(response.stdout)


def match_connection(connections, host, source_ip, source_port, started):
    """Require a complete tuple and recent start, never host-only/global-last matching."""
    matches = []
    for item in connections:
        if not isinstance(item, dict):
            continue
        meta = item.get('metadata', {})
        if not isinstance(meta, dict):
            continue
        try:
            date = datetime.datetime.fromisoformat(item['start'].replace('Z', '+00:00')).timestamp()
            valid = (str(meta.get('sourceIP', '')) == source_ip
                     and int(meta.get('sourcePort', 0)) == source_port
                     and str(meta.get('host', '')).rstrip('.').casefold() == host.casefold()
                     and int(meta.get('destinationPort', 0)) == 443
                     and started - 2 <= date <= time.time() + 1)
        except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
            valid = False
        if valid:
            matches.append(item)
    return matches


def read_header(sock, first=b''):
    # Byte-wise reads only the CONNECT response headers; response capped.
    result = bytearray(first)
    while not result.endswith(b'\r\n\r\n'):
        data = sock.recv(1)
        if not data or len(result) >= 16384:
            raise ValueError('proxy_response')
        result.extend(data)
    line = bytes(result).split(b'\r\n', 1)[0].split()
    return int(line[1])


def connect_loopback(address, timeout=TIMEOUT):
    # Numeric AF_INET avoids getaddrinfo/idna, absent on python3-light.
    if address[0] != '127.0.0.1':
        raise ValueError('non_loopback')
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(address)
        return sock
    except BaseException:
        sock.close()
        raise


def https_head(target, proxy_port):
    """Separate request: total verified HTTPS HEAD duration, never CONNECT-ack RTT.

    Only fixed hostnames, no redirects/body/retries. Headers stay in memory solely
    to recognize denial/challenge responses; they are never returned or cached.
    """
    result = {'ms': -1, 'http_status': None, 'https_verified': False,
              'request_status': 'error', 'auto_probe_blocked': False}
    auth = os.environ.get('MX_PROXY_AUTH', '')
    if auth and (':' not in auth or any(ord(c) < 32 or ord(c) == 127 for c in auth)):
        result['request_status'] = 'proxy_auth_invalid'
        return result
    escaped = auth.replace('\\', '\\\\').replace('"', '\\"')
    config = 'proxy-user = "%s"\n' % escaped if auth else ''
    command = ['curl', '--disable', '--silent', '--noproxy', '',
               '--proxy', 'http://127.0.0.1:%d' % proxy_port,
               '--config', '-', '--proto', '=https', '--max-redirs', '0',
               '--max-time', '6', '--connect-timeout', '4',
               '--suppress-connect-headers', '-I', '-o', '/dev/null', '-D', '-',
               '--write-out', '\nATHENA_TIMING %{time_starttransfer} %{time_appconnect} %{time_total} %{http_code} %{http_connect}\n',
               'https://%s/' % TARGETS[target]]
    # Do not pass controller/proxy secrets in the child environment either.
    environment = dict(os.environ)
    environment.pop('MX_SECRET', None)
    environment.pop('MX_PROXY_AUTH', None)
    try:
        response = subprocess.run(command, input=config.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=6, env=environment)
        if response.returncode and response.stdout.rstrip().endswith(b' 407'):
            result.update(request_status='proxy_auth_required', request_proxy_status=407)
            return result
        if response.returncode:
            result['request_status'] = ('timeout' if response.returncode == 28 else
                                        'tls_error' if response.returncode in (35, 51, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91) else 'error')
            return result
        if len(response.stdout) > 65536:
            return result
        headers, marker, timing = response.stdout.rpartition(b'\nATHENA_TIMING ')
        if not marker:
            return result
        start, appconnect, total, code, proxy_code = timing.split()
        start, appconnect, total, code = float(start), float(appconnect), float(total), int(code)
        if int(proxy_code) != 200:
            result.update(request_status='proxy_auth_required' if int(proxy_code) == 407 else 'error',
                          request_proxy_status=int(proxy_code))
            return result
        # --suppress-connect-headers and positive TLS handshake timing exclude a
        # local CONNECT acknowledgement from masquerading as the final response.
        statuses = [int(line.split()[1]) for line in headers.splitlines() if line.startswith(b'HTTP/')]
        if not statuses or statuses[-1] != code or not 100 <= code <= 599 or not (0 < appconnect <= total <= 6) or not (0 <= start <= total):
            return result
        result.update(http_status=code, https_verified=True)
        lower = headers.lower()
        challenge = any(token in lower for token in
                        (b'cf-mitigated: challenge', b'captcha', b'x-vercel-mitigated: challenge',
                         b'challenge-platform', b'cf-chl-', b'proof-of-work', b'altcha', b'turnstile'))
        if challenge or code in (403, 429):
            result.update(request_status='challenge' if challenge else 'http_denied', auto_probe_blocked=True)
        elif code >= 400:
            result['request_status'] = 'http_error'
        else:
            result.update(request_status='ok', ms=round(total * 1000))
    except subprocess.TimeoutExpired:
        result['request_status'] = 'timeout'
    except (OSError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
        pass
    return result


def probe(target, proxy_port, api_port, secret, fetch=controller, connect=connect_loopback):
    host = TARGETS[target]
    result = {'ts': int(time.time()), 'ms': -1, 'node': '', 'group': '', 'chains': [],
              'rule': '', 'rulePayload': '', 'status': 'proxy_error', 'measurement': 'https_head_total', 'request_separate': True, 'request_status': 'not_attempted', 'route_status': 'proxy_error', 'http_status': None, 'proxy_status': None, 'https_verified': False}
    sock = None
    phase = 'proxy_error'
    try:
        started = time.time()
        timer = time.monotonic()
        sock = connect(('127.0.0.1', proxy_port), timeout=TIMEOUT)
        sock.settimeout(TIMEOUT)
        source_ip, source_port = sock.getsockname()[:2]
        # Hold this CONNECT socket while tracing. No TLS/HTTP request is made;
        # this verifies proxy TCP setup, not HTTPS service availability.
        auth = os.environ.get('MX_PROXY_AUTH', '')
        auth_header = ''
        if auth:
            if ':' not in auth or any(ord(c) < 32 or ord(c) == 127 for c in auth):
                phase = 'proxy_auth_invalid'
                raise ValueError('invalid_proxy_auth')
            token = base64.b64encode(auth.encode('utf-8')).decode('ascii')
            auth_header = 'Proxy-Authorization: Basic %s\r\n' % token
        sock.sendall(('CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n%s\r\n' % (host, host, auth_header)).encode('ascii'))
        result['proxy_status'] = read_header(sock)
        if result['proxy_status'] != 200:
            result['ms'] = -1
            if result['proxy_status'] == 407:
                phase = 'proxy_auth_required'
            raise ValueError('connect_rejected')
        phase = 'controller_error'
        captured = []
        for attempt in range(4):
            data = fetch('/connections', api_port, secret)
            captured = match_connection(data.get('connections', []), host, source_ip, source_port, started)
            if captured:
                break
            if attempt < 3:
                time.sleep(0.08)
        if len(captured) > 1:
            result['status'] = 'ambiguous'
        elif not captured:
            result['status'] = 'uncaptured'
        else:
            item = captured[0]
            chains = item.get('chains', [])
            if isinstance(chains, list) and chains and all(isinstance(v, str) and v and not any(ord(c) < 32 for c in v) for v in chains):
                # Preserve raw chain order. Validate terminal/group types using
                # the current API snapshot instead of assuming chain direction.
                proxies = fetch('/proxies', api_port, secret).get('proxies', {})
                groups = {'selector', 'urltest', 'fallback', 'loadbalance', 'smart'}
                leaves = [n for n in chains if isinstance(proxies.get(n), dict)
                          and str(proxies[n].get('type', '')).casefold() not in groups
                          and proxies[n].get('type')]
                group_names = [n for n in chains if isinstance(proxies.get(n), dict)
                               and str(proxies[n].get('type', '')).casefold() in groups]
                result.update(chains=chains, node=leaves[0] if len(leaves) == 1 else '',
                              group=group_names[0] if len(group_names) == 1 else '', groups=group_names,
                              rule=str(item.get('rule', '')), rulePayload=str(item.get('rulePayload', '')),
                              status='ok' if len(leaves) == 1 else 'uncaptured')
            else:
                result['status'] = 'uncaptured'
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        result['status'] = phase
    finally:
        result['elapsed_ms'] = max(0, round((time.monotonic() - timer) * 1000))
        if sock is not None:
            sock.close()
    result['route_status'] = result['status']
    if result['proxy_status'] == 200:
        result.update(https_head(target, proxy_port))
    return result


def load_cache(directory):
    try:
        data = json.loads((directory / 'site-probes.json').read_text())
        if data.get('v') == 1 and isinstance(data.get('sites'), dict):
            for value in data['sites'].values():
                if isinstance(value, dict) and value.get('measurement') != 'https_head_total':
                    value.update(ms=-1, https_verified=False, request_status='not_attempted')
            return data
    except (OSError, ValueError, AttributeError):
        pass
    return {'v': 1, 'sites': {}}


def save_cache(directory, data):
    fd, filename = tempfile.mkstemp(prefix='.site-probes.', dir=directory)
    try:
        with os.fdopen(fd, 'w') as output:
            json.dump(data, output, ensure_ascii=False)
            output.write('\n')
        os.replace(filename, directory / 'site-probes.json')
    finally:
        if os.path.exists(filename):
            os.unlink(filename)


def configured_proxy_auth():
    # Read an already-enabled local OpenClash account; never copy it to disk/argv.
    if 'MX_PROXY_AUTH' in os.environ:
        return os.environ['MX_PROXY_AUTH']
    try:
        data = subprocess.check_output(['uci', '-q', 'show', 'openclash'], text=True,
                                       stderr=subprocess.DEVNULL, timeout=3)
        sections = []
        for line in data.splitlines():
            if line.endswith('=authentication'):
                sections.append(line.split('=', 1)[0])
        for section in sections:
            def field(name):
                return subprocess.check_output(['uci', '-q', 'get', section + '.' + name],
                                               text=True, stderr=subprocess.DEVNULL, timeout=3).rstrip('\n')
            if field('enabled') == '1':
                return field('username') + ':' + field('password')
    except (OSError, subprocess.SubprocessError):
        pass
    return ''

def main(argv):
    if not argv or argv[0] not in ('probe', 'selected', 'status'):
        return {'ok': False, 'error': 'invalid'}
    command = argv[0]
    raw = argv[1] if len(argv) == 2 else ''
    ids = list(dict.fromkeys(raw.split(',')))
    if command != 'status' and (not ids or any(i not in TARGETS for i in ids) or (command == 'probe' and len(ids) != 1)):
        return {'ok': False, 'error': 'invalid'}
    directory = Path(os.environ.get('MX_DIR', '/tmp/athenawrt-metrics'))
    directory.mkdir(parents=True, exist_ok=True)
    if command == 'status':
        return dict(load_cache(directory), ok=True, selected=os.environ.get('MX_SELECTED', ''))
    os.environ['MX_PROXY_AUTH'] = configured_proxy_auth()
    # One batch globally, one socket at a time; no per-click pileups.
    with (directory / 'site-probes.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'ok': False, 'error': 'busy'}
        cache = load_cache(directory)
        if command == 'probe' and cache['sites'].get(ids[0], {}).get('auto_probe_blocked'):
            return dict(cache['sites'][ids[0]], ok=True, target=ids[0])
        if command == 'selected':
            ids = [i for i in ids if (cache['sites'].get(i, {}).get('measurement') != 'https_head_total'
                      or time.time() - cache['sites'].get(i, {}).get('ts', 0) >= 300)
                   and cache['sites'].get(i, {}).get('status') != 'proxy_auth_required'
                   and not cache['sites'].get(i, {}).get('auto_probe_blocked')]
            if not ids:
                return {'ok': True, 'updated': []}
        try:
            api_port = int(os.environ.get('MX_CLASH_PORT', '9090'))
            secret = os.environ.get('MX_SECRET', '')
            config = controller('/configs', api_port, secret)
            proxy_port = int(config.get('mixed-port') or config.get('port') or 0)
            if not 1 <= proxy_port <= 65535:
                raise ValueError('proxy_port')
            # Sequential on python3-light: no concurrent.futures/logging package.
            # A single in-flight socket plus global flock keeps load bounded.
            values = [probe(i, proxy_port, api_port, secret) for i in ids]
            cache['sites'].update(zip(ids, values))
        except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
            for i in ids:
                cache['sites'][i] = {'ts': int(time.time()), 'ms': -1, 'node': '', 'group': '', 'chains': [],
                                      'rule': '', 'rulePayload': '', 'status': 'controller_error', 'http_status': None,
                                      'measurement': 'https_head_total', 'request_separate': True, 'request_status': 'not_attempted', 'route_status': 'controller_error', 'proxy_status': None, 'https_verified': False}
        save_cache(directory, cache)
        if command == 'probe':
            return dict(cache['sites'][ids[0]], ok=True, target=ids[0])
        return {'ok': True, 'updated': ids}


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), ensure_ascii=False))
    except (OSError, ValueError):
        print('{"ok":false,"error":"unavailable"}')
