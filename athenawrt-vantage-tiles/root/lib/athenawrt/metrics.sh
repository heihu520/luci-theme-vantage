#!/bin/sh
# Collector for the Vantage dashboard tiles (vantage.tile.oclash / agh / dnslink).
# A tile's ubus call must answer in milliseconds from what is already there: no network, no program, no big file.
# So this runs apart from rpcd, a little every few seconds, and leaves small "key=value" files in a RAM directory
# for the plugin to read. All paths and external commands can be replaced for tests.

MX_DIR=${MX_DIR:-/tmp/athenawrt-metrics}
MX_QUERYLOG=${MX_QUERYLOG:-/var/lib/adguardhome/data/querylog.json}
MX_AGH_LINES=${MX_AGH_LINES:-1000}
MX_CLASH_PORT=${MX_CLASH_PORT:-9090}
MX_PROBE_URL=${MX_PROBE_URL:-http://www.gstatic.com/generate_204}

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
 d=$(mx_clash --variable "node=$n" --variable "url=$u" --expand-url "$b/proxies/{{node:url}}/delay?url={{url:url}}&timeout=3000" | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
 echo "${d:--1}"
}

# $1 = 1 also looks the two addresses up. Deduplicates unique landing nodes via mihomo's /proxies/<node>/delay API.
mx_probe() {
 local d v b="http://127.0.0.1:$MX_CLASH_PORT" idx=0 nd key found
 d=${TMPDIR:-/tmp}/mx-probe.$$
 mkdir -p "$d" || return 1
 mx_node_delay "$b" DIRECT http://www.baidu.com > "$d/baidu" &
 mx_node_delay "$b" DIRECT http://music.163.com > "$d/music" &
 mx_node_delay "$b" DIRECT http://www.bilibili.com > "$d/bilibili" &
 mx_node_delay "$b" DIRECT http://weixin.qq.com > "$d/wechat" &
 : > "$d/nodes.map"
 for nd in \
  "${MX_N_GITHUB:-${MX_NODE:-}}" "${MX_N_YOUTUBE:-${MX_NODE:-}}" "${MX_N_GOOGLE:-${MX_NODE:-}}" \
  "${MX_N_OPENAI:-${MX_NODE:-}}" "${MX_N_CLAUDE:-${MX_NODE:-}}" "${MX_N_TELEGRAM:-${MX_NODE:-}}" \
  "${MX_N_STEAM:-${MX_NODE:-}}" "${MX_N_NETFLIX:-${MX_NODE:-}}" "${MX_N_TWITTER:-${MX_NODE:-}}" \
  "${MX_N_DISCORD:-${MX_NODE:-}}" "${MX_N_APPLE:-${MX_NODE:-}}" "${MX_N_BYBIT:-${MX_NODE:-}}"; do
  [ -n "$nd" ] || continue
  found=$(awk -F'\t' -v n="$nd" '$2 == n { print $1; exit }' "$d/nodes.map")
  if [ -z "$found" ]; then
   idx=$((idx + 1))
   printf '%s\t%s\n' "$idx" "$nd" >> "$d/nodes.map"
   mx_node_delay "$b" "$nd" "$MX_PROBE_URL" > "$d/n_$idx" &
  fi
 done
 if [ "$1" = 1 ]; then mx_ip_cn > "$d/ipcn" & mx_ip_fw > "$d/ipfw" & fi
 wait
 mx_pick_node_ms() {
  local id
  [ -n "$1" ] || { echo -1; return 0; }
  id=$(awk -F'\t' -v n="$1" '$2 == n { print $1; exit }' "$d/nodes.map")
  [ -n "$id" ] && cat "$d/n_$id" 2>/dev/null || echo -1
 }
 MX_C_BAIDU=$(cat "$d/baidu" 2>/dev/null); MX_C_MUSIC=$(cat "$d/music" 2>/dev/null)
 MX_C_BILIBILI=$(cat "$d/bilibili" 2>/dev/null); MX_C_WECHAT=$(cat "$d/wechat" 2>/dev/null)
 MX_C_GITHUB=$(mx_pick_node_ms "${MX_N_GITHUB:-${MX_NODE:-}}")
 MX_C_YOUTUBE=$(mx_pick_node_ms "${MX_N_YOUTUBE:-${MX_NODE:-}}")
 MX_C_GOOGLE=$(mx_pick_node_ms "${MX_N_GOOGLE:-${MX_NODE:-}}")
 MX_C_OPENAI=$(mx_pick_node_ms "${MX_N_OPENAI:-${MX_NODE:-}}")
 MX_C_CLAUDE=$(mx_pick_node_ms "${MX_N_CLAUDE:-${MX_NODE:-}}")
 MX_C_TELEGRAM=$(mx_pick_node_ms "${MX_N_TELEGRAM:-${MX_NODE:-}}")
 MX_C_STEAM=$(mx_pick_node_ms "${MX_N_STEAM:-${MX_NODE:-}}")
 MX_C_NETFLIX=$(mx_pick_node_ms "${MX_N_NETFLIX:-${MX_NODE:-}}")
 MX_C_TWITTER=$(mx_pick_node_ms "${MX_N_TWITTER:-${MX_NODE:-}}")
 MX_C_DISCORD=$(mx_pick_node_ms "${MX_N_DISCORD:-${MX_NODE:-}}")
 MX_C_APPLE=$(mx_pick_node_ms "${MX_N_APPLE:-${MX_NODE:-}}")
 MX_C_BYBIT=$(mx_pick_node_ms "${MX_N_BYBIT:-${MX_NODE:-}}")
 if [ "$1" = 1 ]; then
  # a failed lookup keeps the last address
  v=$(cat "$d/ipcn" 2>/dev/null); [ -z "$v" ] || MX_IP_CN=$v
  v=$(cat "$d/ipfw" 2>/dev/null); [ -z "$v" ] || MX_IP_FW=$v
 fi
 rm -rf "$d"
 return 0
}

mx_follow_node() {
 local f="$1" n="$2" kind next i seen=' '
 [ -n "$n" ] || return 0
 i=0
 while [ "$i" -lt 6 ]; do
  case "$n" in *'"'*|*'\'*) return 0 ;; esac
  case "$seen" in *" $n "*) return 0 ;; esac
  seen="$seen$n "
  kind=$(jsonfilter -i "$f" -e "@.proxies[\"$n\"].type" 2>/dev/null)
  [ -n "$kind" ] || return 0
  case "$kind" in Selector|URLTest|Fallback|LoadBalance|Smart)
   [ "$i" -lt 5 ] || return 0
   next=$(jsonfilter -i "$f" -e "@.proxies[\"$n\"].now" 2>/dev/null)
   [ -n "$next" ] || return 0
   n=$next
   ;;
  *) printf '%s' "$n"; return 0 ;;
  esac
  i=$((i+1))
 done
 return 0
}

mx_resolve_group() {
 local f="$1" pat="$2" g n
 g=$(awk -v pat="$pat" 'BEGIN{RS="}"} /"now":/{ if (match($0, /"name":"[^"]+"/)) { nm=substr($0,RSTART+8,RLENGTH-9); if (nm ~ pat) {print nm; exit} } }' "$f" 2>/dev/null)
 [ -n "$g" ] || { printf '%s' "${MX_NODE:-}"; return 0; }
 n=$(mx_follow_node "$f" "$g")
 printf '%s' "$n"
}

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
 if [ "$1" = 1 ] || [ ! -f "$MX_DIR/oclash_sites.kv" ]; then
  {
   printf 'ts=%s\n' "$(mx_now)"
   printf 'ms_baidu=%s\nnode_baidu=%s\n' "${MX_C_BAIDU:--1}" '直连'
   printf 'ms_music=%s\nnode_music=%s\n' "${MX_C_MUSIC:--1}" '直连'
   printf 'ms_bilibili=%s\nnode_bilibili=%s\n' "${MX_C_BILIBILI:--1}" '直连'
   printf 'ms_wechat=%s\nnode_wechat=%s\n' "${MX_C_WECHAT:--1}" '直连'
   printf 'ms_github=%s\nnode_github=%s\n' "${MX_C_GITHUB:--1}" "${MX_N_GITHUB:-${MX_NODE:-}}"
   printf 'ms_youtube=%s\nnode_youtube=%s\n' "${MX_C_YOUTUBE:--1}" "${MX_N_YOUTUBE:-${MX_NODE:-}}"
   printf 'ms_google=%s\nnode_google=%s\n' "${MX_C_GOOGLE:--1}" "${MX_N_GOOGLE:-${MX_NODE:-}}"
   printf 'ms_openai=%s\nnode_openai=%s\n' "${MX_C_OPENAI:--1}" "${MX_N_OPENAI:-${MX_NODE:-}}"
   printf 'ms_claude=%s\nnode_claude=%s\n' "${MX_C_CLAUDE:--1}" "${MX_N_CLAUDE:-${MX_NODE:-}}"
   printf 'ms_telegram=%s\nnode_telegram=%s\n' "${MX_C_TELEGRAM:--1}" "${MX_N_TELEGRAM:-${MX_NODE:-}}"
   printf 'ms_steam=%s\nnode_steam=%s\n' "${MX_C_STEAM:--1}" "${MX_N_STEAM:-${MX_NODE:-}}"
   printf 'ms_netflix=%s\nnode_netflix=%s\n' "${MX_C_NETFLIX:--1}" "${MX_N_NETFLIX:-${MX_NODE:-}}"
   printf 'ms_twitter=%s\nnode_twitter=%s\n' "${MX_C_TWITTER:--1}" "${MX_N_TWITTER:-${MX_NODE:-}}"
   printf 'ms_discord=%s\nnode_discord=%s\n' "${MX_C_DISCORD:--1}" "${MX_N_DISCORD:-${MX_NODE:-}}"
   printf 'ms_apple=%s\nnode_apple=%s\n' "${MX_C_APPLE:--1}" "${MX_N_APPLE:-${MX_NODE:-}}"
   printf 'ms_bybit=%s\nnode_bybit=%s\n' "${MX_C_BYBIT:--1}" "${MX_N_BYBIT:-${MX_NODE:-}}"
  } | mx_write oclash_sites
 fi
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
 # follow the groups down to the node that really carries the traffic (names go inside the filter: no URL encoding),
 # starting from the group the final MATCH rule of the running configuration sends everything else to
 MX_NODE=$(mx_follow_node "$f" "$(mx_top_group)")
 [ -n "$MX_NODE" ] && n=$MX_NODE || n=''
 MX_N_GITHUB=$(mx_resolve_group "$f" 'GitHub|github|开发|Dev')
 MX_N_YOUTUBE=$(mx_resolve_group "$f" 'YouTube|youtube|视频|流媒体|Media')
 MX_N_GOOGLE=$(mx_resolve_group "$f" 'Google|google|谷歌')
 MX_N_OPENAI=$(mx_resolve_group "$f" 'OpenAI|ChatGPT|GPT|AI')
 MX_N_CLAUDE=$(mx_resolve_group "$f" 'Claude|Anthropic|AI|OpenAI')
 MX_N_TELEGRAM=$(mx_resolve_group "$f" 'Telegram|telegram|电报|TG')
 MX_N_STEAM=$(mx_resolve_group "$f" 'Steam|steam|游戏|Game')
 MX_N_NETFLIX=$(mx_resolve_group "$f" 'Netflix|奈飞|流媒体|Media')
 MX_N_TWITTER=$(mx_resolve_group "$f" 'Twitter|推特|X|社交')
 MX_N_DISCORD=$(mx_resolve_group "$f" 'Discord|游戏|社交')
 MX_N_APPLE=$(mx_resolve_group "$f" 'Apple|苹果|iCloud')
 MX_N_BYBIT=$(mx_resolve_group "$f" 'Bybit|bybit|交易所|币圈|Crypto')
 MX_TOTAL=$(jsonfilter -i "$f" -e '@.proxies[@.type!="Selector"&&@.type!="URLTest"&&@.type!="Fallback"&&@.type!="LoadBalance"&&@.type!="Direct"&&@.type!="Reject"&&@.type!="RejectDrop"&&@.type!="Compatible"&&@.type!="Pass"&&@.type!="Smart"].alive' 2>/dev/null | grep -c .)
 MX_ALIVE=$(jsonfilter -i "$f" -e '@.proxies[@.type!="Selector"&&@.type!="URLTest"&&@.type!="Fallback"&&@.type!="LoadBalance"&&@.type!="Direct"&&@.type!="Reject"&&@.type!="RejectDrop"&&@.type!="Compatible"&&@.type!="Pass"&&@.type!="Smart"].alive' 2>/dev/null | grep -c true)
 rm -f "$f"
 # a live delay test of that node, like the delay widgets of the Clash dashboards
 MX_DELAY=-1
 if [ -n "$n" ]; then
  MX_DELAY=$(mx_clash --variable "node=$n" --variable "url=$MX_PROBE_URL" --expand-url "$1/proxies/{{node:url}}/delay?url={{url:url}}&timeout=3000" | sed -n 's/.*"delay":\([0-9]*\).*/\1/p')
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
 local f="$MX_DIR/oclash_sites.kv" sel
 sel=$(uci -q get athenawrt_update.main.oclash_sites 2>/dev/null | tr -cd 'a-z,' || :)
 if [ ! -f "$f" ]; then
  printf '{"ok":false,"error":"not_ready","selected":"%s"}\n' "$sel"
  return 0
 fi
 awk -v sel="$sel" '
 BEGIN {
  split("baidu music bilibili wechat github youtube google openai claude telegram steam netflix twitter discord apple bybit", keys, " ")
 }
 /^ms_/ {
  k = substr($0, 4); eq = index(k, "=")
  if (eq > 1) { v = substr(k, eq + 1); k = substr(k, 1, eq - 1); if (v ~ /^(-1|[0-9]+)$/) ms[k] = v }
 }
 /^node_/ {
  k = substr($0, 6); eq = index(k, "=")
  if (eq > 1) { v = substr(k, eq + 1); k = substr(k, 1, eq - 1); gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); gsub(/[\r\n\t]/, "", v); nd[k] = v }
 }
 END {
  printf "{\"ok\":true,\"selected\":\"%s\",\"sites\":{", sel
  for (i = 1; i <= 16; i++) {
   k = keys[i]
   m = (k in ms) ? ms[k] : "-1"
   n = (k in nd) ? nd[k] : ""
   if (i > 1) printf ","
   printf "\"%s\":{\"ms\":%s,\"node\":\"%s\"}", k, m, n
  }
  printf "}}\n"
 }' "$f"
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
 local target="$1" url="$MX_PROBE_URL" kvkey='' skey='' ms=-1 node='' B="http://127.0.0.1:$MX_CLASH_PORT"
 case "$target" in
  baidu) url='http://www.baidu.com'; kvkey='c_baidu'; skey='ms_baidu'; node='DIRECT' ;;
  music) url='http://music.163.com'; kvkey='c_music'; skey='ms_music'; node='DIRECT' ;;
  bilibili) url='http://www.bilibili.com'; skey='ms_bilibili'; node='DIRECT' ;;
  wechat) url='http://weixin.qq.com'; skey='ms_wechat'; node='DIRECT' ;;
  github) kvkey='c_github'; skey='ms_github' ;;
  youtube) kvkey='c_youtube'; skey='ms_youtube' ;;
  google) skey='ms_google' ;;
  openai) skey='ms_openai' ;;
  claude) skey='ms_claude' ;;
  telegram) skey='ms_telegram' ;;
  steam) skey='ms_steam' ;;
  netflix) skey='ms_netflix' ;;
  twitter) skey='ms_twitter' ;;
  discord) skey='ms_discord' ;;
  apple) skey='ms_apple' ;;
  bybit) skey='ms_bybit' ;;
  node) kvkey='delay' ;;
  *) printf '{"ok":false,"error":"invalid"}\n'; return 0 ;;
 esac
 if [ -n "$(mx_clash_pid)" ]; then
  if [ "$target" = "node" ]; then
   node=$(sed -n 's/^node=//p' "$MX_DIR/oclash.kv" 2>/dev/null | head -n 1)
  elif [ -z "$node" ]; then
   node=$(sed -n "s/^node_${target}=//p" "$MX_DIR/oclash_sites.kv" 2>/dev/null | head -n 1)
   [ -n "$node" ] || node=$(sed -n 's/^node=//p' "$MX_DIR/oclash.kv" 2>/dev/null | head -n 1)
  fi
  if [ -n "$node" ]; then
   MX_SECRET=$(mx_uci openclash.config.dashboard_password)
   ms=$(mx_node_delay "$B" "$node" "$url")
  fi
 fi
 case "$ms" in -1|[0-9]*) ;; *) ms=-1 ;; esac
 [ -n "$kvkey" ] && { mx_kv_update_file "$MX_DIR/oclash.kv" "$kvkey" "$ms" || :; }
 [ -n "$skey" ] && { mx_kv_update_file "$MX_DIR/oclash_sites.kv" "$skey" "$ms" || :; }
 printf '{"ok":true,"target":"%s","ms":%s}\n' "$target" "$ms"
}
