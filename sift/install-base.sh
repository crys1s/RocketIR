#!/usr/bin/env bash
# Install what an agent VM needs on a plain Ubuntu 22.04+ or Debian 12+ VM, and nothing else. SIFT isn't required.
#   sudo ./install-base.sh [--host-ip 10.0.20.10]      with the address, also tests the way to the container host
# Safe to run again. It locks nothing down: take a snapshot, then run setup-sift.sh.
# Add forensic tools for a case with apt as you need them.
set -euo pipefail
umask 022
host_ip=''
while [ $# -gt 0 ]; do case $1 in
  --host-ip) host_ip=${2:?--host-ip needs an address}; shift 2;;
  *) echo "Unknown option: $1" >&2; exit 2;; esac; done
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 2; }
[ -z "$host_ip" ] || [[ $host_ip =~ ^[0-9.]+$ ]] || { echo "Write --host-ip as an IPv4 address" >&2; exit 2; }
command -v apt-get >/dev/null || { echo "This needs Ubuntu or Debian" >&2; exit 2; }
[ -d /run/systemd/system ] || { echo "This needs a VM running systemd" >&2; exit 2; }
case $(dpkg --print-architecture) in amd64|arm64) ;; *) echo "Claude Code needs a 64-bit Intel, AMD or ARM machine" >&2; exit 2;; esac

export DEBIAN_FRONTEND=noninteractive
get() { apt-get install -y -q --no-install-recommends "$@"; }
apt-get update -q
get ca-certificates curl gnupg sudo python3 procps nfs-common nftables auditd rsyslog sleuthkit acl tmux

# Claude Code from Anthropic's signed repository, so every account can run it. The key must be the published one:
# https://code.claude.com/docs/en/setup
want=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
key=$(mktemp); trap 'rm -f "$key"' EXIT
curl -fsSL --retry 3 https://downloads.claude.ai/keys/claude-code.asc -o "$key"
have=$(gpg --batch --show-keys --with-colons "$key" 2>/dev/null | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}')
[ "$have" = "$want" ] || { echo "The Claude Code signing key isn't the published one, so nothing from it was installed. Got: ${have:-no key}" >&2; exit 1; }
install -d -m 755 /etc/apt/keyrings
install -m 644 "$key" /etc/apt/keyrings/claude-code.asc
echo "deb [signed-by=/etc/apt/keyrings/claude-code.asc] https://downloads.claude.ai/claude-code/apt/stable stable main" > /etc/apt/sources.list.d/claude-code.list
apt-get update -q
get claude-code

echo; bad=0
for c in sudo nft fls icat rsyslogd auditctl augenrules mount.nfs python3 pkill tmux claude; do      # what setup-sift.sh, rir-case and the agent call
  command -v "$c" >/dev/null || { echo "MISSING  $c" >&2; bad=1; }; done
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "MISSING  Python 3.10 or newer" >&2; bad=1; }
[ $bad = 0 ] || exit 1
echo "Installed: Claude Code $(cd / && claude --version), $(python3 --version)"
ram=$(awk '/^MemTotal/{print int($2/1048576+0.5)}' /proc/meminfo)
[ "$ram" -ge 8 ] || echo "Note: this VM has about $ram GB of RAM. One agent may use 6 GB, so give it 8, or pass --memory to setup-sift.sh."
if [ -n "$host_ip" ]; then for port in 8443 5514 2049; do
  if timeout 5 bash -c "</dev/tcp/$host_ip/$port" 2>/dev/null; then echo "Reached  $host_ip port $port"
  else echo "NO ANSWER from $host_ip port $port ($([ $port = 8443 ] && echo MCP server || { [ $port = 5514 ] && echo log receiver || echo NFS; }))" >&2; bad=1; fi; done; fi
[ $bad = 0 ] || { echo "The packages are in, but fix the connection before you go on." >&2; exit 1; }
echo "Ready. Take a snapshot, copy ca.crt from the host, then: sudo ./setup-sift.sh --host-ip ${host_ip:-<host address>} --ca ca.crt"
