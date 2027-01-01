#!/usr/bin/env bash
# Turn a SIFT or plain Ubuntu/Debian VM into the agent's workstation. Run once as root, then snapshot the VM.
#   sudo ./setup-sift.sh --host-ip 10.0.20.10 --ca ca.crt [--mcp-name mcp.rir.lab] [--host-data /srv/rir] [--ollama 10.0.20.30:11434]
#        [--memory 6G] [--cpu 200%]      most that one agent may use
# Run install-base.sh first. It installs the packages this needs, and Claude Code for all users.
set -euo pipefail
umask 022
cd "$(dirname "$0")"
host_ip='' ca='' name=mcp.rir.lab data=/srv/rir ollama='' compact=400000 memory=6G cpu=200%
while [ $# -gt 0 ]; do case $1 in
  --host-ip) host_ip=$2; shift 2;; --ca) ca=$2; shift 2;; --mcp-name) name=$2; shift 2;;
  --host-data) data=$2; shift 2;; --ollama) ollama=$2; shift 2;; --compact-at) compact=$2; shift 2;;
  --memory) memory=$2; shift 2;; --cpu) cpu=$2; shift 2;;
  *) echo "Unknown option: $1" >&2; exit 2;; esac; done
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 2; }
[[ $host_ip =~ ^[0-9.]+$ ]] || { echo "Need --host-ip" >&2; exit 2; }
[ -f "$ca" ] || { echo "Need --ca with the lab CA from the host ($data/secrets/ca.crt)" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "This needs a VM running systemd" >&2; exit 2; }
missing=(); for c in sudo nft fls rsyslogd auditctl mount.nfs tmux; do command -v "$c" >/dev/null || missing+=("$c"); done
[ ${#missing[@]} = 0 ] || { echo "Install first: ${missing[*]}" >&2; exit 2; }

install -d -m 755 /opt/rir /etc/rir /etc/rir/agents /etc/rir/keys /etc/rir/logins /etc/claude-code /evidence /exports /cases
install -d -m 750 -g adm /var/log/rir
install -m 755 audit-hook.py call-log.py check-ollama.py check-identity.py launch /opt/rir/
install -m 644 spending.py prices.json INSTRUCTIONS.md ../mcp/persistence.json /opt/rir/
install -m 755 rir rir-ok rir-survey rir-plaso rir-timeline rir-skill rir-run rir-brief /usr/local/bin/
install -d -m 755 /opt/rir/guides/playbooks; install -m 644 guides/*.* /opt/rir/guides/; install -m 644 guides/playbooks/* /opt/rir/guides/playbooks/
install -m 755 rir-case rir-enter /usr/local/sbin/
install -m 644 "$ca" /etc/rir/ca.crt
install -m 644 tmux.conf /etc/rir/tmux.conf
cat /etc/ssl/certs/ca-certificates.crt "$ca" > /etc/rir/ca-bundle.crt
printf 'RIR_HOST_IP=%s\nRIR_MCP_NAME=%s\nRIR_HOST_DATA=%s\nRIR_OLLAMA=%s\nRIR_COMPACT_AT=%s\nRIR_MEMORY=%s\nRIR_CPU=%s\n' "$host_ip" "$name" "$data" "${ollama:-$host_ip:11434}" "$compact" "$memory" "$cpu" > /etc/rir/lab.env

install -m 644 managed-settings.json /etc/claude-code/managed-settings.json
install -d -m 755 /etc/claude-code/.claude /etc/claude-code/.claude/agents
install -m 644 agents/*.md /etc/claude-code/.claude/agents/
for s in skills/*/; do install -d -m 755 "/etc/claude-code/.claude/$s"; install -m 644 "$s"* "/etc/claude-code/.claude/$s"; done      # skills an administrator added here stay
install -m 644 INSTRUCTIONS.md /etc/claude-code/CLAUDE.md      # loaded in every session; the agent can't move it
cat > /etc/claude-code/managed-mcp.json <<JSON
{"mcpServers": {"rocketir": {"type": "http", "url": "https://$name:8443/mcp", "headers": {"Authorization": "Bearer \${RIR_TOKEN}"}}}}
JSON
sed "s/@NAME@/$name/" codex.toml > /opt/rir/codex.toml

# Any login may run rir, but rir-enter only starts the agent that login owns.
echo 'ALL ALL=(root) NOPASSWD: /usr/local/sbin/rir-enter' > /etc/sudoers.d/rir
chmod 440 /etc/sudoers.d/rir; visudo -cqf /etc/sudoers.d/rir

sed -i '/# rir-mcp$/d' /etc/hosts; echo "$host_ip $name # rir-mcp" >> /etc/hosts
sed "s/@HOST@/$host_ip/" firewall.nft > /etc/rir/firewall.nft
nft -c -f /etc/rir/firewall.nft && nft -f /etc/rir/firewall.nft
cat > /etc/systemd/system/rir-firewall.service <<'UNIT'
[Unit]
Description=Limit what the forensic agent can reach
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/rir/firewall.nft
[Install]
WantedBy=multi-user.target
UNIT

# After a restart, an open case gets its evidence and model access back.
cat > /etc/systemd/system/rir-resume.service <<'UNIT'
[Unit]
Description=Reopen the forensic case that was open before the restart
After=network-online.target rir-firewall.service
Wants=network-online.target
ConditionPathExists=/etc/rir/case
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rir-case resume
Restart=on-failure
RestartSec=20
[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/rir-call-log.service <<'UNIT'
[Unit]
Description=Write down every tool call the forensic agents make
[Service]
ExecStart=/usr/bin/python3 -I /opt/rir/call-log.py
RuntimeDirectory=rir
RuntimeDirectoryMode=0755
Group=adm
Restart=always
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/log/rir
ProtectHome=read-only
PrivateNetwork=yes
[Install]
WantedBy=multi-user.target
UNIT

# Both logs are root's files. Nothing an agent sends to syslog itself is forwarded, so it can't fake an entry.
cat > /etc/rsyslog.d/30-rir.conf <<RSYS
module(load="imfile")
input(type="imfile" File="/var/log/rir/calls.log" Tag="rir-agent:" Ruleset="rir")
input(type="imfile" File="/var/log/audit/audit.log" Tag="rir-audit:" Ruleset="rir")
ruleset(name="rir") {
  action(type="omfwd" target="$host_ip" port="5514" protocol="tcp" action.resumeRetryCount="-1"
         queue.type="LinkedList" queue.filename="rir" queue.saveOnShutdown="on")
}
RSYS
echo "-a always,exit -F arch=b64 -S execve,execveat -F uid>=61000 -F uid<=61099 -k rir-agent" > /etc/audit/rules.d/rir.rules
# Stops a program from typing into the terminal of whoever started it.
if [ -e /proc/sys/dev/tty/legacy_tiocsti ]; then echo 'dev.tty.legacy_tiocsti = 0' > /etc/sysctl.d/90-rir.conf; sysctl -q -p /etc/sysctl.d/90-rir.conf || true; fi
chown -R root:root /etc/rir /etc/claude-code /opt/rir
chmod 644 /etc/rir/*.* /etc/claude-code/*.* /etc/systemd/system/rir-*.service /etc/rsyslog.d/30-rir.conf /etc/audit/rules.d/rir.rules
systemctl daemon-reload
systemctl enable -q rir-firewall rir-resume rir-call-log
systemctl restart rir-firewall rir-call-log rsyslog
augenrules --load >/dev/null || echo "Audit rules load at the next boot" >&2
echo "SIFT is ready. Take a clean snapshot now, then: sudo rir-case start <case> <name> --model ..."
