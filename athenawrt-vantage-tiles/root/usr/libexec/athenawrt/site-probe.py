#!/usr/bin/python3
"""Exact CONNECT route attribution plus the attributed Mihomo node delay.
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


def percent_encode(value):
    # urllib/idna are not installed on python3-light. Encode UTF-8 path/query
    # bytes, preserving only RFC3986 unreserved ASCII (never slash or percent).
    safe = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'
    return ''.join(chr(byte) if byte in safe else '%%%02X' % byte for byte in value.encode('utf-8'))


def core_node_delay(node, api_port, secret):
    """Mihomo/OpenClash node test, NOT a target-domain request or website RTT."""
    result = {'ms': -1, 'request_status': 'unavailable'}
    if (not isinstance(node, str) or not node or len(node) > 1024
            or any(ord(c) < 32 or ord(c) == 127 for c in node)
            or not 1 <= int(api_port) <= 65535
            or any(ord(c) < 32 or ord(c) == 127 for c in secret)):
        return result
    path = '/proxies/%s/delay?url=%s&timeout=5000' % (
        percent_encode(node), percent_encode('https://www.gstatic.com/generate_204'))
    escaped = secret.replace('\\', '\\\\').replace('"', '\\"')
    config = 'header = "Authorization: Bearer %s"\n' % escaped if secret else ''
    environment = dict(os.environ)
    environment.pop('MX_SECRET', None)
    environment.pop('MX_PROXY_AUTH', None)
    try:
        response = subprocess.run(
            ['curl', '--disable', '--silent', '--fail', '--noproxy', '*',
             '--max-time', '6', '--config', '-',
             'http://127.0.0.1:%d%s' % (int(api_port), path)],
            input=config.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=6, env=environment)
        if response.returncode == 28:
            result['request_status'] = 'timeout'
        elif not response.returncode and len(response.stdout) <= 16384:
            data = json.loads(response.stdout)
            delay = data.get('delay') if isinstance(data, dict) else None
            if isinstance(delay, int) and not isinstance(delay, bool) and 0 <= delay <= 5000:
                result.update(ms=delay, request_status='ok')
            elif isinstance(data, dict) and 'timeout' in str(data.get('message', '')).lower():
                result['request_status'] = 'timeout'
    except subprocess.TimeoutExpired:
        result['request_status'] = 'timeout'
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        pass
    return result


def probe(target, proxy_port, api_port, secret, fetch=controller, connect=connect_loopback, delays=None):
    host = TARGETS[target]
    result = {'ts': int(time.time()), 'ms': -1, 'node': '', 'group': '', 'chains': [],
              'rule': '', 'rulePayload': '', 'status': 'proxy_error', 'measurement': 'mihomo_node_delay', 'request_separate': True, 'request_status': 'unavailable', 'route_status': 'proxy_error', 'proxy_status': None}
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
    if result['route_status'] == 'ok' and result['node']:
        if delays is None:
            delays = {}
        if result['node'] not in delays:
            delays[result['node']] = core_node_delay(result['node'], api_port, secret)
        result.update(delays[result['node']])
    return result


def load_cache(directory):
    try:
        data = json.loads((directory / 'site-probes.json').read_text())
        if data.get('v') == 1 and isinstance(data.get('sites'), dict):
            for value in data['sites'].values():
                if isinstance(value, dict) and value.get('measurement') != 'mihomo_node_delay':
                    value.update(ms=-1, request_status='unavailable')
                    for key in ('http_status', 'https_verified', 'auto_probe_blocked'):
                        value.pop(key, None)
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
        if command == 'selected':
            ids = [i for i in ids if (cache['sites'].get(i, {}).get('measurement') != 'mihomo_node_delay'
                      or time.time() - cache['sites'].get(i, {}).get('ts', 0) >= 300)
                   and cache['sites'].get(i, {}).get('status') != 'proxy_auth_required']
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
            delays = {}
            values = [probe(i, proxy_port, api_port, secret, delays=delays) for i in ids]
            cache['sites'].update(zip(ids, values))
        except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
            for i in ids:
                cache['sites'][i] = {'ts': int(time.time()), 'ms': -1, 'node': '', 'group': '', 'chains': [],
                                      'rule': '', 'rulePayload': '', 'status': 'controller_error',
                                      'measurement': 'mihomo_node_delay', 'request_separate': True, 'request_status': 'unavailable', 'route_status': 'controller_error', 'proxy_status': None}
        save_cache(directory, cache)
        if command == 'probe':
            return dict(cache['sites'][ids[0]], ok=True, target=ids[0])
        return {'ok': True, 'updated': ids}


if __name__ == '__main__':
    try:
        print(json.dumps(main(sys.argv[1:]), ensure_ascii=False))
    except (OSError, ValueError):
        print('{"ok":false,"error":"unavailable"}')
