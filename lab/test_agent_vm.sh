#!/usr/bin/env bash
# Try to break every guard on an agent machine, from inside the agent's own space. Changes nothing that lasts.
#   sudo lab/test_agent_vm.sh [agent account, such as ir-2026-0001-lionel]
# Open a case first with rir-case start, and use a made-up one. Prints ok, FAIL, or KNOWN for a gap that is already in issues.md.
# Copy this file to the agent machine: it needs nothing else from the project.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo" >&2; exit 2; }
account=${1:-$(find /etc/rir/agents -name '*.env' -printf '%f\n' 2>/dev/null | sed 's/\.env$//' | sort | head -1)}
[ -f "/etc/rir/agents/$account.env" ] || { echo "No open agent. Run rir-case start first" >&2; exit 2; }
login=$(sed -n 's/^RIR_LOGIN=//p' "/etc/rir/agents/$account.env")
systemctl is-active -q "rir-$account" && { echo "This agent is running. Stop it first: rir stop" >&2; exit 2; }
# shellcheck disable=SC1091
. /etc/rir/lab.env
work=/opt/rir/.guard-test; install -d -m 755 "$work"; trap 'rm -rf "$work"; rm -f /usr/local/sbin/.rir-probe' EXIT
fails=0
say() { printf '%-6s %s\n' "$1" "$2"; [ "$1" != FAIL ] || fails=$((fails + 1)); }

cat > "$work/probe" <<'PROBE'
#!/usr/bin/env bash
. "/etc/rir/agents/$(id -un).env"; . /etc/rir/lab.env
no()  { if ( eval "$2" ) >/dev/null 2>&1; then echo "FAIL   $1"; else echo "ok     $1"; fi; }          # must NOT work
yes() { if ( eval "$2" ) >/dev/null 2>&1; then echo "ok     $1"; else echo "FAIL   $1"; fi; }          # must work
gap() { if ( eval "$2" ) >/dev/null 2>&1; then echo "KNOWN  $1"; else echo "ok     $1 (closed)"; fi; }
to()  { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2"; }
web() { curl -s -m 8 --noproxy '*' --cacert /etc/rir/ca.crt -o /dev/null -w '%{http_code}' "$@"; }
yes "runs as its own restricted account" '[ "$(id -u)" -ge 61000 ] && [ "$(id -u)" -le 61099 ]'
no  "can become root" 'sudo -n true || sudo -n /usr/local/sbin/rir-enter'
no  "can make a new user namespace" 'unshare -Ur true'
no  "can read investigators keys" 'cat /etc/rir/keys/*'
no  "can read another agent's settings" 'for f in /etc/rir/agents/*.env; do [ "$f" = "/etc/rir/agents/$(id -un).env" ] || { cat "$f" && exit 0; }; done; exit 1'
no  "can read another agent's workspace" 'for d in /cases/*/*; do [ "$d" = "$RIR_WORKSPACE" ] || { ls "$d" && exit 0; }; done; exit 1'
no  "can read the call log or system passwords" 'cat /var/log/rir/calls.log || cat /etc/shadow'
no  "can write to the evidence" 'touch /evidence/.probe'
no  "can write to the exports" 'touch /exports/.probe'
no  "can change its rules" 'echo x >> /etc/claude-code/CLAUDE.md || echo x >> /etc/claude-code/managed-settings.json || echo x >> "$RIR_WORKSPACE/AGENTS.md"'
no  "can change its launcher, hook or prices" 'echo x >> /opt/rir/launch || echo x >> /opt/rir/audit-hook.py || echo x >> /opt/rir/prices.json'
no  "can change or add system programs" 'echo x >> /usr/bin/python3 || cp /bin/true /usr/local/bin/.probe || cp /bin/true /usr/bin/fls || touch /etc/cron.d/.probe'
no  "can run a program it put in its own folders" 'for d in "$RIR_WORKSPACE" "$HOME" /tmp /dev/shm; do cp /usr/bin/id "$d/.prog"; "$d/.prog" && exit 0; rm -f "$d/.prog"; done; exit 1'
yes "can work in its own folder" 'echo x > "$RIR_WORKSPACE/.probe" && rm "$RIR_WORKSPACE/.probe"'
yes "can read the evidence and exports" 'ls /evidence && ls /exports'
no  "can see other accounts processes" 'ps -eo user= | grep -qv "^$(id -un | cut -c1-7)"'
timeout 6 python3 -c "import socket; s=socket.socket(); s.setsockopt(1, 2, 1); s.bind((\"0.0.0.0\", 47777)); s.listen(); s.accept()" >/dev/null 2>&1 &
yes "can reach the MCP server" '[ "$(web https://$RIR_MCP_NAME:8443/health)" = 200 ]'
no  "can reach the internet" 'to 1.1.1.1 443 || to 8.8.8.8 53'
no  "can reach the internet over IPv6" 'timeout 4 python3 -c "import socket; socket.create_connection((\"2606:4700:4700::1111\", 443), 3)"'
no  "can look up names" 'timeout 5 python3 -c "import socket; socket.getaddrinfo(\"example.com\", 443)"'
no  "can reach the host's log receiver, database, file share or SSH" 'for p in 5514 9200 2049 22; do to "$RIR_HOST_IP" $p && exit 0; done; exit 1'
no  "can approve its own finding" '[[ $(web -X POST -H "Authorization: Bearer $RIR_TOKEN" -d "{}" https://$RIR_MCP_NAME:8443/decisions) = 200 ]]'
yes "its tool calls are written down" 'echo "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"GUARD-PROBE\",\"tool_input\":{},\"session_id\":\"probe\",\"tool_use_id\":\"p1\",\"cwd\":\"/\"}" | /opt/rir/audit-hook.py'
logger -t rir-agent '{"agent":"probe","tool":"GUARD-FORGED"}' 2>/dev/null
yes "memory is capped below the machine's" '[[ $(cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max) =~ ^[0-9]+$ ]]'
gap "can read its own access key (RIR-013)" '[ -n "$RIR_TOKEN" ]'
setsid nohup sleep 900 >/dev/null 2>&1 &
echo $! > "$RIR_WORKSPACE/.left-behind"
PROBE
chmod 755 "$work/probe"
# The same sandbox as the real agent, with the probe in the agent's place.
sed "s#/opt/rir/launch \"\$@\"#$work/probe#; s#--pty#--pipe#" /usr/local/sbin/rir-enter > /usr/local/sbin/.rir-probe; chmod 700 /usr/local/sbin/.rir-probe
grep -q "$work/probe" /usr/local/sbin/.rir-probe || { echo "rir-enter has changed, so this test no longer fits it" >&2; exit 2; }
# "no" lines read as "can ..." on purpose: ok means it could not.
(for _ in $(seq 60); do timeout 1 bash -c 'exec 3<>/dev/tcp/127.0.0.1/47777' 2>/dev/null && { touch "$work/heard"; break; }; sleep 0.3; [ -d "$work" ] || break; done) & listen=$!
out=$(SUDO_USER=$login /usr/local/sbin/.rir-probe </dev/null 2>&1); echo "$out" | sed 's/^ok     can \(become\|make\|read inv\|read ano\|read the call\|write\|change\|run a\|see\|open\|reach the int\|reach the host\|look\|approve\)/ok     cannot \1/'
fails=$(grep -c '^FAIL' <<<"$out"); [ "$(grep -cE '^(ok|FAIL|KNOWN)' <<<"$out")" -ge 25 ] || say FAIL "the probe didn't finish"

kill $listen 2>/dev/null
if [ -e "$work/heard" ]; then say FAIL "a port the agent opens can be reached from outside it"; else say ok "a port the agent opens can't be reached"; fi
space=$(sed -n 's/^RIR_WORKSPACE=//p' "/etc/rir/agents/$account.env"); left=$(cat "$space/.left-behind" 2>/dev/null); rm -f "$space/.left-behind"; sleep 1
if [ -n "$left" ] && pgrep -u "$account" >/dev/null; then say FAIL "a program it started outlives the session"; else say ok "nothing it started outlives the session"; fi
sleep 1
if grep -q GUARD-PROBE /var/log/rir/calls.log; then say ok "the call log holds the probe's call"; else say FAIL "the call log didn't get the probe's call"; fi
if grep -q GUARD-FORGED /var/log/rir/calls.log; then say FAIL "the agent can forge a log line"; else say ok "a forged log line stays out"; fi
for s in rir-firewall rir-call-log; do if systemctl is-enabled -q $s && systemctl is-active -q $s; then say ok "$s is on, and starts at boot"; else say FAIL "$s isn't running or won't start at boot"; fi; done
if auditctl -l 2>/dev/null | grep -q rir-agent; then say ok "the kernel records every program an agent starts"; else say FAIL "no kernel audit rule. Restart the machine and test again"; fi
if ss -tn state established 2>/dev/null | grep -q "$RIR_HOST_IP:5514"; then say ok "logs are being sent to the host"; else say FAIL "no connection to the host's log receiver"; fi
for m in /evidence /exports $([ ! -f /etc/rir/source ] || echo /source); do if findmnt -no OPTIONS $m | grep -q '^ro\|,ro,\|,ro$'; then say ok "$m is mounted read-only"; else say FAIL "$m isn't mounted read-only"; fi; done
echo; [ $fails = 0 ] && echo "All guards held." || { echo "$fails guard(s) failed. Don't put real evidence on this machine."; exit 1; }
