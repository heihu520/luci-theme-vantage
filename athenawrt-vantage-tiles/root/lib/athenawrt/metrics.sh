#!/bin/sh
# Collector for the Vantage dashboard tiles (vantage.tile.oclash / agh / dnslink).
# A tile's ubus call must answer in milliseconds from what is already there: no network, no program, no big file.
# So this runs apart from rpcd, a little every few seconds, and leaves small "key=value" files in a RAM directory
# for the plugin to read. All paths and external commands can be replaced for tests.

MX_DIR=${MX_DIR:-/tmp/athenawrt-metrics}
MX_QUERYLOG=${MX_QUERYLOG:-/var/lib/adguardhome/data/querylog.json}
MX_AGH_LINES=${MX_AGH_LINES:-1000}
MX_CLASH_PORT=${MX_CLASH_PORT:-9090}
MX_PROBE_URL=${MX_PROBE_URL:-https://www.gstatic.com/generate_204}

mx_now() { date +%s; }
mx_uci() { uci -q get "$1" 2>/dev/null; }
# Clash's external controller; $@ = curl arguments (a URL last).
mx_clash() { curl -s -m 4 -H "Authorization: Bearer $MX_SECRET" "$@"; }
mx_clash_pid() { pidof clash 2>/dev/null | cut -d ' ' -f 1; }
mx_rss_bytes() { awk '/VmRSS/ { print $2 * 1024; exit }' "/proc/$1/status" 2>/dev/null; }
mx_listen_table() { netstat -lntu 2>/dev/null; }

# stdin: "key=value" lines -> $MX_DIR/<name>.kv, replaced as a whole
mx_write() {
 mkdir -p "$MX_DIR" || return 1
 cat > "$MX_DIR/$1.tmp" && mv "$MX_DIR/$1.tmp" "$MX_DIR/$1.kv"
}

# ---- AdGuard Home: numbers from the last lines of its query log, local noise kept apart
# AdGuard Home's "Reason" values 3 to 8 are blocked answers (list, safe browsing, parental, invalid, safe search, service).
# Queries from the router itself (127.0.0.1, ::1) are counted apart: they are the probes and reverse lookups of
# local tools, not downstream devices.
mx_agh_stats() {
 awk '
 function field(re, skip,   s) { if (match($0, re)) return substr($0, RSTART + skip, RLENGTH - skip); return "" }
 {
  ip = field("\"IP\":\"[^\"]*\"", 6); gsub(/"/, "", ip)
  qh = field("\"QH\":\"[^\"]*\"", 6); gsub(/"/, "", qh)
  r = field("\"Reason\":[0-9]+", 9) + 0
  e = field("\"Elapsed\":[0-9]+", 10) + 0
  cached = ($0 ~ /"Cached":true/)
  if (ip == "127.0.0.1" || ip == "::1") { local++; next }
  n++
  if (r >= 3 && r <= 8) { blocked++; if (qh != "") top[qh]++ }
  if (cached) hit++
  if (e > 0) { esum += e; ecount++ }
  if (ip != "" && !(ip in seen)) { seen[ip] = 1; clients++ }
 }
 END {
  best = ""; bn = 0
  for (d in top) if (top[d] > bn) { bn = top[d]; best = d }
  printf "n=%d\nblocked=%d\nhit=%d\nlocal=%d\nclients=%d\n", n, blocked, hit, local, clients
  printf "ms=%.1f\n", (ecount ? esum / ecount / 1000000 : 0)
  printf "top=%s\n", best
 }'
}

mx_agh() {
 {
  printf 'ts=%s\n' "$(mx_now)"
  # AdGuard Home keeps its first records in memory and writes the file only after a batch: until then there is nothing to count
  if [ -r "$MX_QUERYLOG" ]; then tail -n "$MX_AGH_LINES" "$MX_QUERYLOG" | mx_agh_stats; else printf 'nolog=1\nn=0\nblocked=0\nhit=0\nlocal=0\nclients=0\nms=0\ntop=\n'; fi
 } | mx_write agh
}

# ---- the "access check" and "IP address" widgets of the OpenClash page, measured from the router itself
# The router's own traffic follows the same OpenClash rules as a LAN device, so the answers match what a phone sees:
# domestic sites straight out, foreign ones through the node.
# milliseconds until the first byte of the answer (not the whole page), -1 when it failed or timed out
mx_curl_time() { curl -s -o /dev/null -m 6 -w '%{time_starttransfer}' "$1"; }
mx_ms() {
 local t
 t=$(mx_curl_time "$1") || { echo -1; return 0; }
 awk -v t="$t" 'BEGIN { v = int(t * 1000); if (v <= 0) v = -1; print v }'
}
mx_http() { curl -s -m 6 -A 'Mozilla/5.0' "$1"; }
# address out of IPIP.NET's text ("当前 IP：1.2.3.4  来自于：…") and out of ipify's plain text
mx_ip_cn() { mx_http http://myip.ipip.net | sed -n 's/.*IP：\([0-9a-fA-F.:]*\).*/\1/p' | head -n 1; }
mx_ip_fw() { mx_http https://api.ipify.org | grep -E '^[0-9a-fA-F.:]{3,45}$' | head -n 1; }

mx_node_delay() {
 local b="$1" n="$2" u="${3:-$MX_PROBE_URL}" d
 [ -n "$n" ] || { echo -1; return 0; }
 d=$(mx_clash -m 7 --variable "node=$n" --variable "url=$u" --expand-url "$b/proxies/{{node:url}}/delay?url={{url:url}}&timeout=5000" | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
 echo "${d:--1}"
}

# $1 = 1 also looks the two addresses up. Deduplicates unique landing nodes via mihomo's /proxies/<node>/delay API.
mx_site_probe() {
 MX_SECRET="$(mx_uci openclash.config.dashboard_password)" MX_DIR="$MX_DIR" MX_CLASH_PORT="$MX_CLASH_PORT" \
  python3 "${MX_SITE_PROBE:-/usr/libexec/athenawrt/site-probe.py}" "$@"
}

mx_probe() {
 local selected
 selected=$(mx_uci athenawrt_update.main.oclash_sites)
 [ -z "$selected" ] || mx_site_probe selected "$selected" >/dev/null
 # IP address widgets remain separate from the real-domain service requests.
 if [ "$1" = 1 ]; then
  local v
  v=$(mx_ip_cn); [ -z "$v" ] || MX_IP_CN=$v
  v=$(mx_ip_fw); [ -z "$v" ] || MX_IP_FW=$v
 fi
}

# Read the existing /proxies snapshot once per resolution. Object keys, not nested
# history/provider metadata or a record's first "name", identify Clash policies.
mx_snapshot_node() {
 command -v python3 >/dev/null 2>&1 || return 0
 python3 - "$1" "$2" "$3" <<'PYRESOLVE'
import json, sys

GROUPS = {'selector', 'urltest', 'fallback', 'loadbalance', 'smart'}

def safe_name(name):
    return isinstance(name, str) and bool(name) and not any(ord(c) < 32 or ord(c) == 127 for c in name)

def follow(proxies, name):
    seen = set()
    for _ in range(6):
        if not safe_name(name) or name in seen:
            return ''
        seen.add(name)
        item = proxies.get(name)
        if not isinstance(item, dict) or not isinstance(item.get('type'), str) or not item['type']:
            return ''
        if item['type'].casefold() not in GROUPS:
            return name
        name = item.get('now')
    return ''

try:
    with open(sys.argv[1], encoding='utf-8') as source:
        proxies = json.load(source).get('proxies', {})
    result = ''
    if isinstance(proxies, dict):
        result = follow(proxies, sys.argv[3])
    sys.stdout.write(result)
except (OSError, ValueError, TypeError, AttributeError, RecursionError):
    pass
PYRESOLVE
}

mx_follow_node() { mx_snapshot_node "$1" follow "$2"; }

# ---- OpenClash: node, delay, speed, connections (the slow ones are refreshed less often by the loop)
# $1 = refresh the node, delay, connection count and the access checks too (1) or only speed and memory (0)
mx_oclash() {
 local B pid t lookup=0
 pid=$(mx_clash_pid)
 if [ -z "$pid" ]; then printf 'ts=%s\nup=0\n' "$(mx_now)" | mx_write oclash; MX_NODE=''; return 0; fi
 B=http://127.0.0.1:$MX_CLASH_PORT
 MX_SECRET=$(mx_uci openclash.config.dashboard_password)
 t=$(mx_clash "$B/traffic" | head -n 1)
 MX_DOWN=$(printf '%s' "$t" | sed -n 's/.*"down":\([0-9]*\).*/\1/p'); MX_UP=$(printf '%s' "$t" | sed -n 's/.*"up":\([0-9]*\).*/\1/p')
 if [ "$1" = 1 ]; then
  mx_oclash_slow "$B"
  # the addresses change rarely: every tenth slow round (five minutes), at once the first time
  MX_ROUND=$(( ${MX_ROUND:-0} + 1 ))
  if [ -z "$MX_IP_CN$MX_IP_FW" ] || [ $((MX_ROUND % 10)) -eq 0 ]; then lookup=1; fi
  mx_probe "$lookup"
 fi
 {
  printf 'ts=%s\nup=1\n' "$(mx_now)"
  printf 'node=%s\ndelay=%s\nconns=%s\nalive=%s\ntotal=%s\n' "${MX_NODE:-}" "${MX_DELAY:--1}" "${MX_CONNS:-0}" "${MX_ALIVE:-0}" "${MX_TOTAL:-0}"
  printf 'down=%s\nupl=%s\nmem=%s\n' "$(( ${MX_DOWN:-0} * 8 ))" "$(( ${MX_UP:-0} * 8 ))" "$(mx_rss_bytes "$pid")"
  printf 'c_baidu=%s\nc_music=%s\nc_github=%s\nc_youtube=%s\n' "${MX_C_BAIDU:--1}" "${MX_C_MUSIC:--1}" "${MX_C_GITHUB:--1}" "${MX_C_YOUTUBE:--1}"
  printf 'ip_cn=%s\nip_fw=%s\n' "${MX_IP_CN:-}" "${MX_IP_FW:-}"
 } | mx_write oclash

}

# the group named by the last MATCH rule of the running configuration
# Parse only simple flow-rule scalars; unsupported YAML escapes fail closed.
mx_top_group() {
 local cfg
 cfg=${MX_CLASH_CONFIG:-}
 [ -n "$cfg" ] || cfg=/etc/openclash/$(basename "$(mx_uci openclash.config.config_path)")
 [ -r "$cfg" ] || return 0
 command -v python3 >/dev/null 2>&1 || return 0
 python3 - "$cfg" <<'PY'
import json, re, sys

def decode_double(s):
    # YAML permits \UXXXXXXXX; JSON (used for the other common escapes) does not.
    out = []
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s) and s[i + 1] == 'U':
            # Do not reinterpret an escaped backslash (\\U... in YAML means literal \U...)
            nslash = 0
            j = i - 1
            while j >= 0 and s[j] == '\\':
                nslash += 1
                j -= 1
            if nslash % 2 == 0:
                h = s[i + 2:i + 10]
                if len(h) != 8 or not re.fullmatch(r'[0-9A-Fa-f]{8}', h):
                    raise ValueError('bad YAML Unicode escape')
                cp = int(h, 16)
                if cp > 0x10ffff or 0xd800 <= cp <= 0xdfff:
                    raise ValueError('invalid Unicode codepoint')
                out.append(chr(cp))
                i += 10
                continue
        out.append(s[i])
        i += 1
    return json.loads('"' + ''.join(out) + '"')

group = ''
in_rules = False
try:
    with open(sys.argv[1], encoding='utf-8', errors='strict') as f:
        for line in f:
            if re.match(r'^[A-Za-z][A-Za-z0-9_-]*:', line):
                in_rules = line.startswith('rules:')
                continue
            if not in_rules or not re.match(r'^\s*-\s*', line):
                continue
            raw = re.sub(r'^\s*-\s*', '', line).rstrip('\r\n').strip()
            if raw.startswith('"'):
                m = re.match(r'^"((?:\\.|[^"\\])*)"\s*(?:#.*)?$', raw)
                if not m:
                    continue
                value = decode_double(m.group(1))
            elif raw.startswith("'"):
                m = re.match(r"^'((?:''|[^'])*)'\s*(?:#.*)?$", raw)
                if not m:
                    continue
                value = m.group(1).replace("''", "'")
            else:
                value = re.sub(r'\s+#.*$', '', raw).strip()
            r = re.match(r'^MATCH\s*,\s*([^,]+)', value)
            if r:
                group = r.group(1).strip()
except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
    group = ''
sys.stdout.write(group)
PY
}

mx_oclash_slow() {
 local f g n kind i
 f=${TMPDIR:-/tmp}/mx-proxies.$$
 mx_clash "$1/proxies" > "$f"
 # follow the groups down to the node that really carries the traffic using the JSON snapshot,
 # starting from the group the final MATCH rule of the running configuration sends everything else to
 MX_NODE=$(mx_follow_node "$f" "$(mx_top_group)")
 [ -n "$MX_NODE" ] && n=$MX_NODE || n=''
 MX_TOTAL=$(jsonfilter -i "$f" -e '@.proxies[@.type!="Selector"&&@.type!="URLTest"&&@.type!="Fallback"&&@.type!="LoadBalance"&&@.type!="Direct"&&@.type!="Reject"&&@.type!="RejectDrop"&&@.type!="Compatible"&&@.type!="Pass"&&@.type!="Smart"].alive' 2>/dev/null | grep -c .)
 MX_ALIVE=$(jsonfilter -i "$f" -e '@.proxies[@.type!="Selector"&&@.type!="URLTest"&&@.type!="Fallback"&&@.type!="LoadBalance"&&@.type!="Direct"&&@.type!="Reject"&&@.type!="RejectDrop"&&@.type!="Compatible"&&@.type!="Pass"&&@.type!="Smart"].alive' 2>/dev/null | grep -c true)
 rm -f "$f"
 # a live delay test of that node, like the delay widgets of the Clash dashboards
 MX_DELAY=-1
 if [ -n "$n" ]; then
  MX_DELAY=$(mx_clash -m 7 --variable "node=$n" --variable "url=$MX_PROBE_URL" --expand-url "$1/proxies/{{node:url}}/delay?url={{url:url}}&timeout=5000" | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
  MX_DELAY=${MX_DELAY:--1}
 fi
 # every flow Clash carries: counted in the raw text, which is far cheaper than parsing it
 MX_CONNS=$(mx_clash "$1/connections" | grep -o '"id":"' | grep -c .)
}

# ---- DNS chain: which of the usual DNS ports answer (who they belong to depends on the chain)
mx_dns() {
 local tbl p
 tbl=$(mx_listen_table)
 {
  printf 'ts=%s\n' "$(mx_now)"
  for p in 53 1745 5335 7874; do
   if printf '%s\n' "$tbl" | grep -q ":$p "; then printf 'p%s=1\n' "$p"; else printf 'p%s=0\n' "$p"; fi
  done
 } | mx_write dns
}

# ---- On-demand single-target latency probe & site-route reader
mx_kv_update_file() {
 local f="$1" k="$2" v="$3" now
 [ -f "$f" ] || return 0
 now=$(mx_now)
 awk -v k="$k" -v v="$v" -v ts="$now" '
  BEGIN { done = 0 }
  /^ts=/ { print "ts=" ts; next }
  index($0, k "=") == 1 { print k "=" v; done = 1; next }
  { print }
  END { if (!done) print k "=" v }
 ' "$f" > "$f.probe.$$" && mv "$f.probe.$$" "$f"
}

mx_sites_json() {
 local selected
 selected=$(mx_uci athenawrt_update.main.oclash_sites)
 MX_SELECTED="$selected" mx_site_probe status
}

mx_sites_set() {
 local raw="$1" clean='' item old_ifs="$IFS"
 IFS=,
 for item in $raw; do
  case "$item" in
   baidu|music|bilibili|wechat|github|youtube|google|openai|claude|telegram|steam|netflix|twitter|discord|apple|bybit)
    case ",$clean," in *",$item,"*) ;; *) clean="${clean:+$clean,}$item" ;; esac ;;
  esac
 done
 IFS="$old_ifs"
 [ -n "$clean" ] || { printf '{"ok":false,"error":"empty"}\n'; return 0; }
 uci -q set "athenawrt_update.main.oclash_sites=$clean" && uci -q commit athenawrt_update
 printf '{"ok":true,"selected":"%s"}\n' "$clean"
}

mx_probe_one() {
 local target="$1" node ms=-1
 if [ "$target" != node ]; then
  mx_site_probe probe "$target"
  return
 fi
 # The standalone default-node RTT widget is independent of service attribution.
 node=$(sed -n 's/^node=//p' "$MX_DIR/oclash.kv" 2>/dev/null | head -n 1)
 if [ -n "$node" ] && [ -n "$(mx_clash_pid)" ]; then
  MX_SECRET=$(mx_uci openclash.config.dashboard_password)
  ms=$(mx_node_delay "http://127.0.0.1:$MX_CLASH_PORT" "$node")
 fi
 mx_kv_update_file "$MX_DIR/oclash.kv" delay "$ms" || :
 printf '{"ok":true,"target":"node","ms":%s}\n' "$ms"
}
